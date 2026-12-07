/**
 * Security & Policy Guardrail Specialist Agent.
 * Scans deployment, Kubernetes, IAM/RBAC, API Gateway, and config manifests (JSON AST)
 * for privilege escalations, wildcard RBAC, synthetic secret-leak patterns, missing auth,
 * CORS wildcards, disabled TLS/rate-limiting, and unsafe egress rules.
 * Operates strictly on supplied in-memory manifest payloads (never reads host files).
 */

export const SECURITY_AUDIT_OUTPUT_SCHEMA = {
  type: 'object',
  required: ['criticalCount', 'highCount', 'mediumCount', 'lowCount', 'regressionCount', 'riskScore', 'summary', 'findings'],
  additionalProperties: false,
  properties: {
    criticalCount: { type: 'integer', minimum: 0 },
    highCount: { type: 'integer', minimum: 0 },
    mediumCount: { type: 'integer', minimum: 0 },
    lowCount: { type: 'integer', minimum: 0 },
    regressionCount: { type: 'integer', minimum: 0 },
    riskScore: { type: 'number', minimum: 0, maximum: 100 },
    summary: { type: 'string', minLength: 1 },
    findings: {
      type: 'array',
      items: {
        type: 'object',
        required: ['id', 'ruleId', 'severity', 'regression', 'jsonPointer', 'description', 'remediation'],
        additionalProperties: false,
        properties: {
          id: { type: 'string' },
          ruleId: { type: 'string' },
          severity: { type: 'string', enum: ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] },
          regression: { type: 'boolean' },
          jsonPointer: { type: 'string' },
          evidence: { type: 'string' },
          description: { type: 'string' },
          remediation: { type: 'string' },
        },
      },
    },
  },
};

const SECRET_TOKEN_REGEX = /(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{16,}|sk_(?:live|test)_[A-Za-z0-9]{12,}|xox[baprs]-[A-Za-z0-9-]{12,}|sgn_test_fixture_[A-Za-z0-9]{8,}|tok_fixture_[A-Za-z0-9]{8,})/;
const PRIVATE_KEY_REGEX = /-{5}BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-{5}/;
const SENSITIVE_KEY_REGEX = /(?:^|_|-)(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY|SIGNING_KEY|CREDENTIAL|CLIENT_SECRET)(?:$|_|-)/i;
const SAFE_REF_REGEX = /^(?:\$\{.+\}|vault:\/\/|kms:\/\/|ssm:\/\/|secretref:|env:|<redacted>|\*+$|changeme-ignored)/i;

function escapePointer(segment) {
  return String(segment).replace(/~/g, '~0').replace(/\//g, '~1');
}

function redactSecret(val) {
  const s = String(val);
  if (s.length <= 8) return '****';
  return `${s.slice(0, 4)}****${s.slice(-3)}`;
}

function isPublicSafeRoute(routePath = '') {
  return /^\/?(healthz?|readyz?|livez?|metrics|\.well-known\/)/i.test(String(routePath));
}

function scanManifest(manifest) {
  /** @type {Array<object>} */
  const findings = [];
  if (!manifest || typeof manifest !== 'object') {
    return findings;
  }

  function addFinding({ ruleId, severity, jsonPointer, evidence, description, remediation }) {
    findings.push({
      id: `${ruleId}-${findings.length + 1}`,
      ruleId,
      severity,
      regression: false,
      jsonPointer,
      evidence: evidence ?? '',
      description,
      remediation,
    });
  }

  function walk(node, pointer, keyName = '') {
    if (node === null || node === undefined) return;

    if (typeof node === 'string') {
      if (PRIVATE_KEY_REGEX.test(node)) {
        addFinding({
          ruleId: 'SEC-SECRET-PATTERN',
          severity: 'CRITICAL',
          jsonPointer: pointer,
          evidence: '-----BEGIN PRIVATE KEY----- (redacted)',
          description: `Embedded private key material found at ${pointer}`,
          remediation: 'Move private keys to KMS/Secret Manager references instead of inline manifests.',
        });
        return;
      }
      if (SECRET_TOKEN_REGEX.test(node)) {
        const match = node.match(SECRET_TOKEN_REGEX);
        addFinding({
          ruleId: 'SEC-SECRET-PATTERN',
          severity: 'CRITICAL',
          jsonPointer: pointer,
          evidence: redactSecret(match ? match[0] : node),
          description: `Credential/token pattern detected at ${pointer}`,
          remediation: 'Replace literal credential with secret store reference and rotate key.',
        });
        return;
      }
      if (keyName && SENSITIVE_KEY_REGEX.test(keyName) && node.trim().length >= 8 && !SAFE_REF_REGEX.test(node.trim())) {
        addFinding({
          ruleId: 'SEC-SECRET-PATTERN',
          severity: 'CRITICAL',
          jsonPointer: pointer,
          evidence: `${keyName}=${redactSecret(node)}`,
          description: `Plaintext secret literal assigned to sensitive key "${keyName}" at ${pointer}`,
          remediation: 'Reference secret via vault://, kms://, or external secretRef.',
        });
        return;
      }
      if (/^http:\/\//i.test(node) && !/^http:\/\/(?:localhost|127\.0\.0\.1|::1)(?:[:/]|$)/i.test(node)) {
        addFinding({
          ruleId: 'SEC-TLS-DISABLED',
          severity: 'HIGH',
          jsonPointer: pointer,
          evidence: node,
          description: `Cleartext HTTP upstream/endpoint configured at ${pointer}`,
          remediation: 'Enforce https:// TLS transport for non-loopback endpoints.',
        });
      }
      return;
    }

    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i += 1) {
        walk(node[i], `${pointer}/${i}`, keyName);
      }
      return;
    }

    if (typeof node !== 'object') return;

    // 1. RBAC / IAM wildcard checks
    const effect = String(node.effect ?? node.Effect ?? 'Allow').toLowerCase();
    const actions = node.actions ?? node.Actions ?? node.verbs ?? node.Action;
    const resources = node.resources ?? node.Resources ?? node.Resource;
    const hasWildcardAction = Array.isArray(actions) ? actions.includes('*') : actions === '*';
    const hasWildcardResource = Array.isArray(resources) ? resources.includes('*') : resources === '*';

    if (effect === 'allow' && (hasWildcardAction || hasWildcardResource)) {
      addFinding({
        ruleId: 'SEC-RBAC-WILDCARD',
        severity: hasWildcardAction && hasWildcardResource ? 'CRITICAL' : 'HIGH',
        jsonPointer: pointer,
        evidence: `actions=${JSON.stringify(actions)} resources=${JSON.stringify(resources)}`,
        description: `Over-privileged wildcard IAM/RBAC rule at ${pointer}`,
        remediation: 'Scope IAM/RBAC actions and resources to explicit least-privilege identifiers.',
      });
    }

    // 2. Container / Pod securityContext checks
    if (node.privileged === true) {
      addFinding({
        ruleId: 'SEC-PRIVILEGED-CONTAINER',
        severity: 'CRITICAL',
        jsonPointer: `${pointer}/privileged`,
        evidence: 'privileged: true',
        description: `Privileged container execution enabled at ${pointer}`,
        remediation: 'Set privileged: false and drop unnecessary Linux capabilities.',
      });
    }
    if (node.allowPrivilegeEscalation === true) {
      addFinding({
        ruleId: 'SEC-PRIVILEGED-CONTAINER',
        severity: 'HIGH',
        jsonPointer: `${pointer}/allowPrivilegeEscalation`,
        evidence: 'allowPrivilegeEscalation: true',
        description: `Container allows privilege escalation at ${pointer}`,
        remediation: 'Explicitly set allowPrivilegeEscalation: false.',
      });
    }
    if (node.runAsUser === 0 || node.runAsNonRoot === false) {
      addFinding({
        ruleId: 'SEC-PRIVILEGED-CONTAINER',
        severity: 'HIGH',
        jsonPointer: pointer,
        evidence: `runAsUser=${node.runAsUser} runAsNonRoot=${node.runAsNonRoot}`,
        description: `Workload permits root UID 0 execution at ${pointer}`,
        remediation: 'Set runAsNonRoot: true and a non-zero runAsUser (e.g. 10001).',
      });
    }
    if (node.hostNetwork === true || node.hostPID === true) {
      addFinding({
        ruleId: 'SEC-PRIVILEGED-CONTAINER',
        severity: 'HIGH',
        jsonPointer: pointer,
        evidence: `hostNetwork=${Boolean(node.hostNetwork)} hostPID=${Boolean(node.hostPID)}`,
        description: `Host namespace sharing enabled at ${pointer}`,
        remediation: 'Disable hostNetwork and hostPID in production workloads.',
      });
    }
    if (Array.isArray(node.capabilities?.add)) {
      const dangerous = node.capabilities.add.filter((c) => ['ALL', 'SYS_ADMIN', 'NET_ADMIN', 'SYS_PTRACE'].includes(String(c).toUpperCase()));
      if (dangerous.length > 0) {
        addFinding({
          ruleId: 'SEC-PRIVILEGED-CONTAINER',
          severity: 'CRITICAL',
          jsonPointer: `${pointer}/capabilities/add`,
          evidence: dangerous.join(','),
          description: `Dangerous Linux capabilities added (${dangerous.join(', ')}) at ${pointer}`,
          remediation: 'Drop all capabilities and avoid SYS_ADMIN / ALL.',
        });
      }
    }

    // 3. Route / Gateway Authentication checks
    if (
      (Object.prototype.hasOwnProperty.call(node, 'authRequired') && node.authRequired === false) ||
      String(node.authentication || '').toLowerCase() === 'none' ||
      node.auth === false
    ) {
      const routePath = node.path || node.route || pointer;
      if (!isPublicSafeRoute(routePath)) {
        const sensitiveRoute = /admin|pay|charge|billing|ledger|user|token|webhook/i.test(String(routePath));
        addFinding({
          ruleId: 'SEC-AUTH-MISSING',
          severity: sensitiveRoute ? 'CRITICAL' : 'HIGH',
          jsonPointer: pointer,
          evidence: `path=${routePath}, auth=disabled`,
          description: `Authentication disabled on non-public route "${routePath}" at ${pointer}`,
          remediation: 'Require authenticated bearer/mTLS/OAuth2 verification on all application routes.',
        });
      }
    }

    // 4. CORS wildcard checks
    if (keyName === 'cors' || Array.isArray(node.allowedOrigins)) {
      const origins = Array.isArray(node.allowedOrigins) ? node.allowedOrigins : [];
      if (origins.includes('*')) {
        const withCreds = node.allowCredentials === true;
        addFinding({
          ruleId: 'SEC-CORS-WILDCARD',
          severity: withCreds ? 'CRITICAL' : 'HIGH',
          jsonPointer: `${pointer}/allowedOrigins`,
          evidence: `allowedOrigins=["*"], allowCredentials=${Boolean(withCreds)}`,
          description: `CORS wildcard "*" configured${withCreds ? ' alongside allowCredentials=true' : ''} at ${pointer}`,
          remediation: 'Restrict CORS allowedOrigins to explicit trusted origin domains.',
        });
      }
    }

    // 5. TLS configuration checks
    if (keyName === 'tls' || Object.prototype.hasOwnProperty.call(node, 'minTlsVersion') || Object.prototype.hasOwnProperty.call(node, 'insecureSkipVerify')) {
      if (node.enabled === false || node.insecureSkipVerify === true) {
        addFinding({
          ruleId: 'SEC-TLS-DISABLED',
          severity: 'CRITICAL',
          jsonPointer: pointer,
          evidence: `enabled=${node.enabled}, insecureSkipVerify=${node.insecureSkipVerify}`,
          description: `TLS enforcement or certificate verification disabled at ${pointer}`,
          remediation: 'Enable TLS and enforce full certificate chain verification.',
        });
      }
      if (node.minTlsVersion && /^(?:1\.0|1\.1|tlsv1(\.0|\.1)?)$/i.test(String(node.minTlsVersion))) {
        addFinding({
          ruleId: 'SEC-TLS-DISABLED',
          severity: 'HIGH',
          jsonPointer: `${pointer}/minTlsVersion`,
          evidence: `minTlsVersion=${node.minTlsVersion}`,
          description: `Deprecated TLS protocol version "${node.minTlsVersion}" allowed at ${pointer}`,
          remediation: 'Set minTlsVersion to 1.2 or 1.3.',
        });
      }
    }

    // 6. Rate limiting checks
    if (keyName === 'rateLimit' || Object.prototype.hasOwnProperty.call(node, 'requestsPerMinute')) {
      if (node.enabled === false) {
        addFinding({
          ruleId: 'SEC-RATE-LIMIT-DISABLED',
          severity: 'MEDIUM',
          jsonPointer: `${pointer}/enabled`,
          evidence: 'rateLimit.enabled=false',
          description: `Gateway/API rate limiting is disabled at ${pointer}`,
          remediation: 'Enable token-bucket or sliding-window rate limiting to prevent abuse.',
        });
      } else if (typeof node.requestsPerMinute === 'number' && node.requestsPerMinute > 100000) {
        addFinding({
          ruleId: 'SEC-RATE-LIMIT-DISABLED',
          severity: 'MEDIUM',
          jsonPointer: `${pointer}/requestsPerMinute`,
          evidence: `requestsPerMinute=${node.requestsPerMinute}`,
          description: `Excessively permissive rate limit (${node.requestsPerMinute} rpm) at ${pointer}`,
          remediation: 'Tighten requestsPerMinute budget to match realistic service capacity.',
        });
      }
    }

    // 7. Unsafe Egress / Metadata CIDR checks
    if (keyName === 'egress' || Object.prototype.hasOwnProperty.call(node, 'cidr')) {
      const cidr = String(node.cidr || '');
      if (cidr === '169.254.169.254/32' || cidr === '169.254.169.254') {
        addFinding({
          ruleId: 'SEC-UNSAFE-EGRESS',
          severity: 'CRITICAL',
          jsonPointer: pointer,
          evidence: `cidr=${cidr}`,
          description: `Direct egress allowed to cloud instance metadata endpoint (${cidr}) at ${pointer}`,
          remediation: 'Block egress to 169.254.169.254/32 and require IMDSv2.',
        });
      } else if (cidr === '0.0.0.0/0' && node.action !== 'deny') {
        addFinding({
          ruleId: 'SEC-UNSAFE-EGRESS',
          severity: 'HIGH',
          jsonPointer: pointer,
          evidence: `cidr=0.0.0.0/0`,
          description: `Unrestricted 0.0.0.0/0 egress rule configured at ${pointer}`,
          remediation: 'Restrict egress rules to approved service CIDRs or DNS allowlists.',
        });
      }
    }

    for (const key of Object.keys(node).sort()) {
      walk(node[key], `${pointer}/${escapePointer(key)}`, key);
    }
  }

  walk(manifest, '');
  return findings;
}

/**
 * Executes the Security & Policy Guardrail Agent.
 * @param {{ baselineManifest?: object, candidateManifest?: object }} input
 */
export function runSecurityAuditAgent(input) {
  const baselineFindings = scanManifest(input?.baselineManifest);
  const candidateFindings = scanManifest(input?.candidateManifest);

  const baselineKeys = new Set(baselineFindings.map((f) => `${f.ruleId}|${f.jsonPointer}|${f.description}`));
  for (const f of candidateFindings) {
    f.regression = !baselineKeys.has(`${f.ruleId}|${f.jsonPointer}|${f.description}`);
  }

  let criticalCount = 0;
  let highCount = 0;
  let mediumCount = 0;
  let lowCount = 0;
  let regressionCount = 0;
  let score = 0;

  for (const f of candidateFindings) {
    if (f.regression) regressionCount += 1;
    const mult = f.regression ? 1.25 : 1.0;
    if (f.severity === 'CRITICAL') {
      criticalCount += 1;
      score += 35 * mult;
    } else if (f.severity === 'HIGH') {
      highCount += 1;
      score += 20 * mult;
    } else if (f.severity === 'MEDIUM') {
      mediumCount += 1;
      score += 10 * mult;
    } else {
      lowCount += 1;
      score += 4 * mult;
    }
  }

  const riskScore = Math.min(100, Math.round(score));
  const summary =
    candidateFindings.length === 0
      ? 'Manifest security & policy audit clean: 0 violations detected.'
      : `Detected ${candidateFindings.length} security finding(s) (${criticalCount} CRITICAL, ${highCount} HIGH, ${mediumCount} MEDIUM; ${regressionCount} newly introduced regression(s)).`;

  return {
    criticalCount,
    highCount,
    mediumCount,
    lowCount,
    regressionCount,
    riskScore,
    summary,
    findings: candidateFindings,
  };
}
