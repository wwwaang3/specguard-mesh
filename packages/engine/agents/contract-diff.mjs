/**
 * Contract & OpenAPI Diff Specialist Agent.
 * Performs deterministic OpenAPI 3.x and JSON Schema AST diffing with local $ref resolution,
 * JSON Pointer tracking, request/response directionality, and auth-scheme downgrade detection.
 */

export const CONTRACT_DIFF_OUTPUT_SCHEMA = {
  type: 'object',
  required: ['mode', 'breakingCount', 'warningCount', 'nonBreakingCount', 'riskScore', 'summary', 'findings'],
  additionalProperties: false,
  properties: {
    mode: { type: 'string', enum: ['openapi', 'json-schema', 'none'] },
    breakingCount: { type: 'integer', minimum: 0 },
    warningCount: { type: 'integer', minimum: 0 },
    nonBreakingCount: { type: 'integer', minimum: 0 },
    riskScore: { type: 'number', minimum: 0, maximum: 100 },
    summary: { type: 'string', minLength: 1 },
    findings: {
      type: 'array',
      items: {
        type: 'object',
        required: ['id', 'category', 'severity', 'breaking', 'jsonPointer', 'description', 'remediation'],
        additionalProperties: false,
        properties: {
          id: { type: 'string' },
          category: { type: 'string' },
          severity: { type: 'string', enum: ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'] },
          breaking: { type: 'boolean' },
          jsonPointer: { type: 'string' },
          path: { type: 'string' },
          description: { type: 'string' },
          baselineValue: {},
          candidateValue: {},
          remediation: { type: 'string' },
        },
      },
    },
  },
};

const HTTP_METHODS = ['get', 'post', 'put', 'patch', 'delete', 'options', 'head', 'trace'];

function escapePointer(segment) {
  return String(segment).replace(/~/g, '~0').replace(/\//g, '~1');
}

function unescapePointer(segment) {
  return String(segment).replace(/~1/g, '/').replace(/~0/g, '~');
}

/**
 * Resolves a local JSON Pointer $ref inside a document with cycle guard.
 * @param {object} rootDoc
 * @param {unknown} node
 * @param {Set<string>} [visited]
 * @returns {object}
 */
export function resolveSchemaNode(rootDoc, node, visited = new Set()) {
  if (!node || typeof node !== 'object') return {};
  if (typeof node.$ref === 'string' && node.$ref.startsWith('#/')) {
    if (visited.has(node.$ref)) {
      return { ...node, $circularRef: true };
    }
    const nextVisited = new Set(visited);
    nextVisited.add(node.$ref);
    const parts = node.$ref.slice(2).split('/').map(unescapePointer);
    let curr = rootDoc;
    for (const part of parts) {
      if (curr && typeof curr === 'object' && Object.prototype.hasOwnProperty.call(curr, part)) {
        curr = curr[part];
      } else {
        return node;
      }
    }
    if (curr && typeof curr === 'object') {
      return resolveSchemaNode(rootDoc, { ...curr, ...Object.fromEntries(Object.entries(node).filter(([k]) => k !== '$ref')) }, nextVisited);
    }
  }
  return node;
}

function getTypesSet(schema) {
  const types = new Set();
  if (Array.isArray(schema.type)) {
    for (const t of schema.type) types.add(t);
  } else if (typeof schema.type === 'string') {
    types.add(schema.type);
  }
  if (schema.nullable === true) {
    types.add('null');
  }
  return types;
}

function authStrengthScore(doc, secList) {
  if (!Array.isArray(secList) || secList.length === 0) return 0;
  const schemes = doc?.components?.securitySchemes || {};
  let best = 0;
  for (const requirement of secList) {
    const names = Object.keys(requirement || {});
    if (names.length === 0) continue;
    let reqScore = 0;
    for (const name of names) {
      const def = schemes[name];
      if (!def) {
        reqScore += 2;
      } else if (def.type === 'oauth2' || def.type === 'openIdConnect') {
        reqScore += 4;
      } else if (def.type === 'http' && String(def.scheme).toLowerCase() === 'bearer') {
        reqScore += 3;
      } else if (def.type === 'apiKey' || def.type === 'http') {
        reqScore += 2;
      } else {
        reqScore += 1;
      }
    }
    best = Math.max(best, reqScore);
  }
  return best;
}

/**
 * Recursively diffs two schemas in either 'request' or 'response' direction.
 */
function diffSchemas({
  baseRoot,
  candRoot,
  baseRaw,
  candRaw,
  direction,
  pointer,
  contextLabel,
  findings,
  visitedPairs = new Set(),
}) {
  const base = resolveSchemaNode(baseRoot, baseRaw);
  const cand = resolveSchemaNode(candRoot, candRaw);
  const pairKey = `${pointer}:${base.$ref || ''}:${cand.$ref || ''}`;
  if (visitedPairs.has(pairKey)) return;
  visitedPairs.add(pairKey);

  // 1. Type compatibility check
  const baseTypes = getTypesSet(base);
  const candTypes = getTypesSet(cand);
  if (baseTypes.size > 0 && candTypes.size > 0) {
    const removedTypes = [...baseTypes].filter((t) => {
      if (candTypes.has(t)) return false;
      // In response, number covers integer; in request, number->integer narrows
      if (direction === 'response' && t === 'integer' && candTypes.has('number')) return false;
      return true;
    });
    const addedTypes = [...candTypes].filter((t) => {
      if (baseTypes.has(t)) return false;
      if (direction === 'request' && t === 'integer' && baseTypes.has('number')) return false;
      return true;
    });

    if (direction === 'request' && removedTypes.length > 0) {
      findings.push({
        id: `CONTRACT-TYPE-NARROW-${findings.length + 1}`,
        category: 'REQUEST_TYPE_NARROWING',
        severity: 'HIGH',
        breaking: true,
        jsonPointer: pointer,
        path: contextLabel,
        description: `Request schema narrowed type at ${contextLabel}: removed [${removedTypes.join(', ')}]`,
        baselineValue: [...baseTypes],
        candidateValue: [...candTypes],
        remediation: 'Preserve previously accepted input types or version the endpoint.',
      });
    } else if (direction === 'response' && (addedTypes.length > 0 || removedTypes.length > 0)) {
      findings.push({
        id: `CONTRACT-RESP-TYPE-${findings.length + 1}`,
        category: 'RESPONSE_TYPE_CHANGE',
        severity: 'HIGH',
        breaking: true,
        jsonPointer: pointer,
        path: contextLabel,
        description: `Response schema type changed at ${contextLabel}: ${[...baseTypes].join('|')} -> ${[...candTypes].join('|')}`,
        baselineValue: [...baseTypes],
        candidateValue: [...candTypes],
        remediation: 'Maintain wire-compatible response types across minor/patch releases.',
      });
    }
  }

  // 2. Format tightening / change
  if (!base.format && cand.format && direction === 'request') {
    findings.push({
      id: `CONTRACT-FORMAT-TIGHTEN-${findings.length + 1}`,
      category: 'REQUEST_CONSTRAINT_TIGHTENED',
      severity: 'MEDIUM',
      breaking: true,
      jsonPointer: `${pointer}/format`,
      path: contextLabel,
      description: `Request format constraint "${cand.format}" newly enforced at ${contextLabel}`,
      baselineValue: null,
      candidateValue: cand.format,
      remediation: 'Validate format on new endpoint version or make enforcement warn-only first.',
    });
  } else if (base.format && cand.format && base.format !== cand.format) {
    findings.push({
      id: `CONTRACT-FORMAT-CHANGED-${findings.length + 1}`,
      category: 'SCHEMA_FORMAT_CHANGED',
      severity: 'HIGH',
      breaking: true,
      jsonPointer: `${pointer}/format`,
      path: contextLabel,
      description: `Schema format changed from "${base.format}" to "${cand.format}" at ${contextLabel}`,
      baselineValue: base.format,
      candidateValue: cand.format,
      remediation: 'Keep existing format or introduce a new field for the new format.',
    });
  }

  // 3. Enum checks
  if (Array.isArray(base.enum) || Array.isArray(cand.enum)) {
    const baseEnum = Array.isArray(base.enum) ? base.enum : [];
    const candEnum = Array.isArray(cand.enum) ? cand.enum : [];
    if (baseEnum.length > 0 && candEnum.length > 0) {
      const removedEnum = baseEnum.filter((v) => !candEnum.includes(v));
      const addedEnum = candEnum.filter((v) => !baseEnum.includes(v));
      if (direction === 'request' && removedEnum.length > 0) {
        findings.push({
          id: `CONTRACT-ENUM-REMOVED-${findings.length + 1}`,
          category: 'REQUEST_ENUM_VALUE_REMOVED',
          severity: 'HIGH',
          breaking: true,
          jsonPointer: `${pointer}/enum`,
          path: contextLabel,
          description: `Request enum values removed at ${contextLabel}: [${removedEnum.join(', ')}]`,
          baselineValue: baseEnum,
          candidateValue: candEnum,
          remediation: 'Continue accepting deprecated enum values with server-side mapping.',
        });
      }
      if (direction === 'request' && addedEnum.length > 0) {
        findings.push({
          id: `CONTRACT-ENUM-ADDED-${findings.length + 1}`,
          category: 'REQUEST_ENUM_VALUE_ADDED',
          severity: 'INFO',
          breaking: false,
          jsonPointer: `${pointer}/enum`,
          path: contextLabel,
          description: `Request enum extended with [${addedEnum.join(', ')}] at ${contextLabel}`,
          baselineValue: baseEnum,
          candidateValue: candEnum,
          remediation: 'No action required; additive request enum value.',
        });
      }
      if (direction === 'response' && addedEnum.length > 0) {
        findings.push({
          id: `CONTRACT-RESP-ENUM-ADDED-${findings.length + 1}`,
          category: 'RESPONSE_ENUM_VALUE_ADDED',
          severity: 'MEDIUM',
          breaking: false,
          jsonPointer: `${pointer}/enum`,
          path: contextLabel,
          description: `Response enum added new value(s) [${addedEnum.join(', ')}] at ${contextLabel}; strict client switches may fail`,
          baselineValue: baseEnum,
          candidateValue: candEnum,
          remediation: 'Verify generated SDK clients handle unknown enum fallback cleanly.',
        });
      }
    }
  }

  // 4. Numeric & length constraint tightening (request)
  if (direction === 'request') {
    if (typeof cand.maxLength === 'number' && (typeof base.maxLength !== 'number' || cand.maxLength < base.maxLength)) {
      findings.push({
        id: `CONTRACT-MAXLEN-${findings.length + 1}`,
        category: 'REQUEST_CONSTRAINT_TIGHTENED',
        severity: 'MEDIUM',
        breaking: true,
        jsonPointer: `${pointer}/maxLength`,
        path: contextLabel,
        description: `Request maxLength tightened (${base.maxLength ?? 'unbounded'} -> ${cand.maxLength}) at ${contextLabel}`,
        baselineValue: base.maxLength ?? null,
        candidateValue: cand.maxLength,
        remediation: 'Avoid tightening input length limits on existing fields.',
      });
    }
    if (typeof cand.minLength === 'number' && (typeof base.minLength !== 'number' || cand.minLength > base.minLength)) {
      findings.push({
        id: `CONTRACT-MINLEN-${findings.length + 1}`,
        category: 'REQUEST_CONSTRAINT_TIGHTENED',
        severity: 'MEDIUM',
        breaking: true,
        jsonPointer: `${pointer}/minLength`,
        path: contextLabel,
        description: `Request minLength increased (${base.minLength ?? 0} -> ${cand.minLength}) at ${contextLabel}`,
        baselineValue: base.minLength ?? 0,
        candidateValue: cand.minLength,
        remediation: 'Keep minimum length backward compatible.',
      });
    }
    if (typeof cand.maximum === 'number' && (typeof base.maximum !== 'number' || cand.maximum < base.maximum)) {
      findings.push({
        id: `CONTRACT-MAXVAL-${findings.length + 1}`,
        category: 'REQUEST_CONSTRAINT_TIGHTENED',
        severity: 'MEDIUM',
        breaking: true,
        jsonPointer: `${pointer}/maximum`,
        path: contextLabel,
        description: `Request maximum lowered (${base.maximum ?? 'unbounded'} -> ${cand.maximum}) at ${contextLabel}`,
        baselineValue: base.maximum ?? null,
        candidateValue: cand.maximum,
        remediation: 'Keep maximum value bounds compatible with existing callers.',
      });
    }
  }

  // 5. Object properties & required set
  const baseProps = base.properties && typeof base.properties === 'object' ? base.properties : {};
  const candProps = cand.properties && typeof cand.properties === 'object' ? cand.properties : {};
  const baseRequired = new Set(Array.isArray(base.required) ? base.required : []);
  const candRequired = new Set(Array.isArray(cand.required) ? cand.required : []);

  const allPropNames = new Set([...Object.keys(baseProps), ...Object.keys(candProps)]);
  for (const propName of [...allPropNames].sort()) {
    const inBase = Object.prototype.hasOwnProperty.call(baseProps, propName);
    const inCand = Object.prototype.hasOwnProperty.call(candProps, propName);
    const propPointer = `${pointer}/properties/${escapePointer(propName)}`;
    const propLabel = `${contextLabel}.${propName}`;

    if (!inBase && inCand) {
      if (direction === 'request' && candRequired.has(propName)) {
        findings.push({
          id: `CONTRACT-REQ-FIELD-ADDED-${findings.length + 1}`,
          category: 'REQUEST_REQUIRED_FIELD_ADDED',
          severity: 'HIGH',
          breaking: true,
          jsonPointer: propPointer,
          path: propLabel,
          description: `New required request field "${propName}" added at ${contextLabel}`,
          baselineValue: null,
          candidateValue: { required: true, type: candProps[propName]?.type || 'object' },
          remediation: 'Make the new field optional with a deterministic server-side default.',
        });
      } else {
        findings.push({
          id: `CONTRACT-PROP-ADDED-${findings.length + 1}`,
          category: direction === 'request' ? 'REQUEST_OPTIONAL_FIELD_ADDED' : 'RESPONSE_FIELD_ADDED',
          severity: 'INFO',
          breaking: false,
          jsonPointer: propPointer,
          path: propLabel,
          description: `Additive optional ${direction} property "${propName}" added at ${contextLabel}`,
          baselineValue: null,
          candidateValue: candProps[propName]?.type || 'any',
          remediation: 'Non-breaking additive schema evolution.',
        });
      }
      continue;
    }

    if (inBase && !inCand) {
      if (direction === 'response') {
        findings.push({
          id: `CONTRACT-RESP-FIELD-REMOVED-${findings.length + 1}`,
          category: 'RESPONSE_FIELD_REMOVED',
          severity: 'HIGH',
          breaking: true,
          jsonPointer: propPointer,
          path: propLabel,
          description: `Response property "${propName}" removed from ${contextLabel}`,
          baselineValue: baseProps[propName]?.type || 'present',
          candidateValue: null,
          remediation: 'Restore response field or deprecate across a full major version cycle.',
        });
      } else {
        const strict = cand.additionalProperties === false;
        findings.push({
          id: `CONTRACT-REQ-FIELD-REMOVED-${findings.length + 1}`,
          category: 'REQUEST_FIELD_REMOVED',
          severity: strict ? 'HIGH' : 'MEDIUM',
          breaking: strict,
          jsonPointer: propPointer,
          path: propLabel,
          description: `Request property "${propName}" removed from ${contextLabel}${strict ? ' (additionalProperties=false rejects callers)' : ''}`,
          baselineValue: baseProps[propName]?.type || 'present',
          candidateValue: null,
          remediation: 'Keep accepting deprecated input property or support alias mapping.',
        });
      }
      continue;
    }

    // Both present: check required shift and recurse
    if (direction === 'request' && !baseRequired.has(propName) && candRequired.has(propName)) {
      findings.push({
        id: `CONTRACT-FIELD-MADE-REQ-${findings.length + 1}`,
        category: 'REQUEST_FIELD_MADE_REQUIRED',
        severity: 'HIGH',
        breaking: true,
        jsonPointer: `${pointer}/required`,
        path: propLabel,
        description: `Existing optional request field "${propName}" became required at ${contextLabel}`,
        baselineValue: false,
        candidateValue: true,
        remediation: 'Keep field optional or supply fallback default when omitted.',
      });
    }
    if (direction === 'response' && baseRequired.has(propName) && !candRequired.has(propName)) {
      findings.push({
        id: `CONTRACT-RESP-FIELD-OPTIONAL-${findings.length + 1}`,
        category: 'RESPONSE_FIELD_MADE_OPTIONAL',
        severity: 'HIGH',
        breaking: true,
        jsonPointer: `${pointer}/required`,
        path: propLabel,
        description: `Guaranteed response field "${propName}" is no longer required at ${contextLabel}`,
        baselineValue: true,
        candidateValue: false,
        remediation: 'Always populate required response properties for backward compatibility.',
      });
    }

    diffSchemas({
      baseRoot,
      candRoot,
      baseRaw: baseProps[propName],
      candRaw: candProps[propName],
      direction,
      pointer: propPointer,
      contextLabel: propLabel,
      findings,
      visitedPairs,
    });
  }

  // Also detect newly required property names not listed in properties map
  for (const reqProp of [...candRequired].sort()) {
    if (!baseRequired.has(reqProp) && !Object.prototype.hasOwnProperty.call(candProps, reqProp) && direction === 'request') {
      findings.push({
        id: `CONTRACT-REQ-CONSTRAINT-${findings.length + 1}`,
        category: 'REQUEST_REQUIRED_FIELD_ADDED',
        severity: 'HIGH',
        breaking: true,
        jsonPointer: `${pointer}/required`,
        path: `${contextLabel}.${reqProp}`,
        description: `Field "${reqProp}" added to required list at ${contextLabel}`,
        baselineValue: false,
        candidateValue: true,
        remediation: 'Avoid adding new required fields to existing request contracts.',
      });
    }
  }

  // 6. Array items recursion
  if (base.items && cand.items) {
    diffSchemas({
      baseRoot,
      candRoot,
      baseRaw: base.items,
      candRaw: cand.items,
      direction,
      pointer: `${pointer}/items`,
      contextLabel: `${contextLabel}[]`,
      findings,
      visitedPairs,
    });
  }
}

function getOperationBodySchema(op) {
  const content = op?.requestBody?.content;
  if (!content || typeof content !== 'object') return null;
  const media = content['application/json'] || Object.values(content)[0];
  return media?.schema || null;
}

function getResponseSchema(resp) {
  const content = resp?.content;
  if (!content || typeof content !== 'object') return null;
  const media = content['application/json'] || Object.values(content)[0];
  return media?.schema || null;
}

function collectParameters(pathItem, op) {
  const map = new Map();
  for (const list of [pathItem?.parameters || [], op?.parameters || []]) {
    for (const p of list) {
      if (!p || !p.name) continue;
      map.set(`${p.in || 'query'}:${p.name}`, p);
    }
  }
  return map;
}

/**
 * Executes the Contract & OpenAPI Diff Specialist Agent.
 * @param {{ baselineSpec?: object, candidateSpec?: object }} input
 */
export function runContractDiffAgent(input) {
  const baseline = input?.baselineSpec;
  const candidate = input?.candidateSpec;
  /** @type {Array<object>} */
  const findings = [];

  if (!baseline && !candidate) {
    return {
      mode: 'none',
      breakingCount: 0,
      warningCount: 0,
      nonBreakingCount: 0,
      riskScore: 0,
      summary: 'No OpenAPI or JSON Schema specifications supplied in bundle.',
      findings: [],
    };
  }

  const isOpenApi = Boolean((baseline && baseline.paths) || (candidate && candidate.paths));
  const mode = isOpenApi ? 'openapi' : 'json-schema';

  if (mode === 'json-schema') {
    diffSchemas({
      baseRoot: baseline || {},
      candRoot: candidate || {},
      baseRaw: baseline || {},
      candRaw: candidate || {},
      direction: 'request',
      pointer: '#',
      contextLabel: '$',
      findings,
    });
  } else {
    const baseDoc = baseline || { paths: {} };
    const candDoc = candidate || { paths: {} };

    // Global security downgrade check
    const baseGlobalAuth = authStrengthScore(baseDoc, baseDoc.security);
    const candGlobalAuth = authStrengthScore(candDoc, candDoc.security);
    if (baseGlobalAuth > 0 && candGlobalAuth < baseGlobalAuth) {
      findings.push({
        id: `CONTRACT-AUTH-GLOBAL-${findings.length + 1}`,
        category: 'AUTH_SCHEME_WEAKENED',
        severity: 'CRITICAL',
        breaking: true,
        jsonPointer: '/security',
        path: 'global.security',
        description: `Global API authentication weakened (strength ${baseGlobalAuth} -> ${candGlobalAuth})`,
        baselineValue: baseDoc.security,
        candidateValue: candDoc.security || [],
        remediation: 'Enforce equal or stronger authentication on all non-public endpoints.',
      });
    }

    const basePaths = baseDoc.paths || {};
    const candPaths = candDoc.paths || {};
    const allPaths = new Set([...Object.keys(basePaths), ...Object.keys(candPaths)]);

    for (const apiPath of [...allPaths].sort()) {
      const inBase = Object.prototype.hasOwnProperty.call(basePaths, apiPath);
      const inCand = Object.prototype.hasOwnProperty.call(candPaths, apiPath);
      const pathPointer = `/paths/${escapePointer(apiPath)}`;

      if (inBase && !inCand) {
        findings.push({
          id: `CONTRACT-PATH-REMOVED-${findings.length + 1}`,
          category: 'ENDPOINT_REMOVED',
          severity: 'CRITICAL',
          breaking: true,
          jsonPointer: pathPointer,
          path: apiPath,
          description: `API path "${apiPath}" removed in candidate specification`,
          baselineValue: Object.keys(basePaths[apiPath] || {}).filter((k) => HTTP_METHODS.includes(k)),
          candidateValue: null,
          remediation: 'Restore path or serve HTTP 410/deprecation headers on a versioned route.',
        });
        continue;
      }

      if (!inBase && inCand) {
        const methods = Object.keys(candPaths[apiPath] || {}).filter((k) => HTTP_METHODS.includes(k));
        findings.push({
          id: `CONTRACT-PATH-ADDED-${findings.length + 1}`,
          category: 'ENDPOINT_ADDED',
          severity: 'INFO',
          breaking: false,
          jsonPointer: pathPointer,
          path: apiPath,
          description: `New API path "${apiPath}" added (${methods.map((m) => m.toUpperCase()).join(', ')})`,
          baselineValue: null,
          candidateValue: methods,
          remediation: 'Non-breaking additive endpoint.',
        });
        continue;
      }

      const basePathItem = basePaths[apiPath] || {};
      const candPathItem = candPaths[apiPath] || {};
      for (const method of HTTP_METHODS) {
        const baseOp = basePathItem[method];
        const candOp = candPathItem[method];
        const opPointer = `${pathPointer}/${method}`;
        const opLabel = `${method.toUpperCase()} ${apiPath}`;

        if (baseOp && !candOp) {
          findings.push({
            id: `CONTRACT-METHOD-REMOVED-${findings.length + 1}`,
            category: 'METHOD_REMOVED',
            severity: 'HIGH',
            breaking: true,
            jsonPointer: opPointer,
            path: opLabel,
            description: `Operation ${opLabel} removed in candidate specification`,
            baselineValue: method.toUpperCase(),
            candidateValue: null,
            remediation: 'Keep operation active until downstream consumers migrate.',
          });
          continue;
        }

        if (!baseOp && candOp) {
          findings.push({
            id: `CONTRACT-METHOD-ADDED-${findings.length + 1}`,
            category: 'METHOD_ADDED',
            severity: 'INFO',
            breaking: false,
            jsonPointer: opPointer,
            path: opLabel,
            description: `Operation ${opLabel} added`,
            baselineValue: null,
            candidateValue: method.toUpperCase(),
            remediation: 'Non-breaking additive operation.',
          });
          continue;
        }

        if (!baseOp || !candOp) continue;

        // Operation-level security weakening
        const baseEffSec = baseOp.security !== undefined ? baseOp.security : baseDoc.security;
        const candEffSec = candOp.security !== undefined ? candOp.security : candDoc.security;
        const baseOpAuth = authStrengthScore(baseDoc, baseEffSec);
        const candOpAuth = authStrengthScore(candDoc, candEffSec);
        if (baseOpAuth > 0 && candOpAuth < baseOpAuth) {
          findings.push({
            id: `CONTRACT-OP-AUTH-${findings.length + 1}`,
            category: 'AUTH_SCHEME_WEAKENED',
            severity: 'CRITICAL',
            breaking: true,
            jsonPointer: `${opPointer}/security`,
            path: opLabel,
            description: `Authentication weakened on ${opLabel} (strength ${baseOpAuth} -> ${candOpAuth})`,
            baselineValue: baseEffSec,
            candidateValue: candEffSec || [],
            remediation: 'Restore required OAuth2/Bearer/API-key security requirement.',
          });
        }

        // Parameters diff
        const baseParams = collectParameters(basePathItem, baseOp);
        const candParams = collectParameters(candPathItem, candOp);
        for (const key of new Set([...baseParams.keys(), ...candParams.keys()])) {
          const bp = baseParams.get(key);
          const cp = candParams.get(key);
          if (!bp && cp) {
            if (cp.required) {
              findings.push({
                id: `CONTRACT-PARAM-REQ-${findings.length + 1}`,
                category: 'REQUEST_REQUIRED_PARAM_ADDED',
                severity: 'HIGH',
                breaking: true,
                jsonPointer: `${opPointer}/parameters`,
                path: `${opLabel} param:${key}`,
                description: `New required ${cp.in} parameter "${cp.name}" added on ${opLabel}`,
                baselineValue: null,
                candidateValue: cp,
                remediation: 'Make new parameter optional with default behavior.',
              });
            } else {
              findings.push({
                id: `CONTRACT-PARAM-OPT-${findings.length + 1}`,
                category: 'REQUEST_OPTIONAL_PARAM_ADDED',
                severity: 'INFO',
                breaking: false,
                jsonPointer: `${opPointer}/parameters`,
                path: `${opLabel} param:${key}`,
                description: `Optional ${cp.in} parameter "${cp.name}" added on ${opLabel}`,
                baselineValue: null,
                candidateValue: cp.name,
                remediation: 'Non-breaking additive parameter.',
              });
            }
          } else if (bp && !cp) {
            findings.push({
              id: `CONTRACT-PARAM-REM-${findings.length + 1}`,
              category: 'REQUEST_PARAM_REMOVED',
              severity: 'MEDIUM',
              breaking: true,
              jsonPointer: `${opPointer}/parameters`,
              path: `${opLabel} param:${key}`,
              description: `Parameter "${bp.name}" (${bp.in}) removed on ${opLabel}`,
              baselineValue: bp,
              candidateValue: null,
              remediation: 'Keep ignoring deprecated parameter rather than removing from schema.',
            });
          } else if (bp && cp) {
            if (!bp.required && cp.required) {
              findings.push({
                id: `CONTRACT-PARAM-BECAME-REQ-${findings.length + 1}`,
                category: 'REQUEST_PARAM_MADE_REQUIRED',
                severity: 'HIGH',
                breaking: true,
                jsonPointer: `${opPointer}/parameters`,
                path: `${opLabel} param:${key}`,
                description: `Parameter "${cp.name}" became required on ${opLabel}`,
                baselineValue: false,
                candidateValue: true,
                remediation: 'Preserve optional parameter behavior.',
              });
            }
            if (bp.schema || cp.schema) {
              diffSchemas({
                baseRoot: baseDoc,
                candRoot: candDoc,
                baseRaw: bp.schema || {},
                candRaw: cp.schema || {},
                direction: 'request',
                pointer: `${opPointer}/parameters/${escapePointer(cp.name)}/schema`,
                contextLabel: `${opLabel} param(${cp.name})`,
                findings,
              });
            }
          }
        }

        // Request body diff
        const baseReqRequired = Boolean(baseOp.requestBody?.required);
        const candReqRequired = Boolean(candOp.requestBody?.required);
        if (!baseReqRequired && candReqRequired && !baseOp.requestBody) {
          findings.push({
            id: `CONTRACT-BODY-REQ-${findings.length + 1}`,
            category: 'REQUEST_BODY_REQUIRED',
            severity: 'HIGH',
            breaking: true,
            jsonPointer: `${opPointer}/requestBody/required`,
            path: opLabel,
            description: `Operation ${opLabel} now mandates a requestBody`,
            baselineValue: false,
            candidateValue: true,
            remediation: 'Keep requestBody optional for backward compatibility.',
          });
        }
        const baseBodySchema = getOperationBodySchema(baseOp);
        const candBodySchema = getOperationBodySchema(candOp);
        if (baseBodySchema && candBodySchema) {
          diffSchemas({
            baseRoot: baseDoc,
            candRoot: candDoc,
            baseRaw: baseBodySchema,
            candRaw: candBodySchema,
            direction: 'request',
            pointer: `${opPointer}/requestBody/content/application~1json/schema`,
            contextLabel: `${opLabel} requestBody`,
            findings,
          });
        }

        // 2xx response diff
        const baseResps = baseOp.responses || {};
        const candResps = candOp.responses || {};
        for (const code of Object.keys(baseResps).filter((c) => /^2\d\d$/.test(c)).sort()) {
          if (!candResps[code]) {
            findings.push({
              id: `CONTRACT-RESP-CODE-REMOVED-${findings.length + 1}`,
              category: 'RESPONSE_STATUS_REMOVED',
              severity: 'HIGH',
              breaking: true,
              jsonPointer: `${opPointer}/responses/${code}`,
              path: `${opLabel} ${code}`,
              description: `Success response status ${code} removed on ${opLabel}`,
              baselineValue: code,
              candidateValue: null,
              remediation: 'Preserve documented success status codes.',
            });
            continue;
          }
          const baseRespSchema = getResponseSchema(baseResps[code]);
          const candRespSchema = getResponseSchema(candResps[code]);
          if (baseRespSchema && candRespSchema) {
            diffSchemas({
              baseRoot: baseDoc,
              candRoot: candDoc,
              baseRaw: baseRespSchema,
              candRaw: candRespSchema,
              direction: 'response',
              pointer: `${opPointer}/responses/${code}/content/application~1json/schema`,
              contextLabel: `${opLabel} ${code}`,
              findings,
            });
          }
        }
      }
    }
  }

  let breakingCount = 0;
  let warningCount = 0;
  let nonBreakingCount = 0;
  let score = 0;

  for (const f of findings) {
    if (f.breaking) {
      breakingCount += 1;
      if (f.severity === 'CRITICAL') score += 30;
      else if (f.severity === 'HIGH') score += 18;
      else score += 10;
    } else if (f.severity === 'MEDIUM' || f.severity === 'LOW') {
      warningCount += 1;
      score += 5;
    } else {
      nonBreakingCount += 1;
    }
  }

  const riskScore = Math.min(100, score);
  const summary =
    breakingCount > 0
      ? `Detected ${breakingCount} breaking contract change(s), ${warningCount} warning(s), and ${nonBreakingCount} non-breaking additive update(s).`
      : `Contract clean: 0 breaking changes (${nonBreakingCount} additive update(s), ${warningCount} warning(s)).`;

  return {
    mode,
    breakingCount,
    warningCount,
    nonBreakingCount,
    riskScore,
    summary,
    findings,
  };
}
