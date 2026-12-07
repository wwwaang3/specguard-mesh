/**
 * Strict zero-dependency JSON Schema validator for specialist tool outputs.
 */

export class SchemaValidationError extends Error {
  /**
   * @param {string} message
   * @param {Array<{ path: string, keyword: string, message: string }>} errors
   */
  constructor(message, errors) {
    super(message);
    this.name = 'SchemaValidationError';
    this.code = 'SCHEMA_VALIDATION_ERROR';
    this.retryable = true;
    this.errors = errors;
  }
}

/**
 * Resolves JSON Schema primitive type of a JS value.
 * @param {unknown} val
 * @returns {string}
 */
function getJsonType(val) {
  if (val === null) return 'null';
  if (Array.isArray(val)) return 'array';
  if (typeof val === 'number') {
    if (!Number.isFinite(val)) return 'invalid-number';
    return Number.isInteger(val) ? 'integer' : 'number';
  }
  return typeof val;
}

/**
 * Checks whether a value matches an allowed JSON Schema type.
 * @param {unknown} value
 * @param {string | string[]} expectedType
 * @returns {boolean}
 */
function matchesType(value, expectedType) {
  const actual = getJsonType(value);
  const allowed = Array.isArray(expectedType) ? expectedType : [expectedType];
  return allowed.some((type) => {
    if (type === 'number') {
      return actual === 'number' || actual === 'integer';
    }
    return actual === type;
  });
}

/**
 * Validates a value against a JSON Schema subset recursively.
 * @param {object} schema
 * @param {unknown} value
 * @param {string} [path]
 * @returns {{ valid: boolean, errors: Array<{ path: string, keyword: string, message: string }> }}
 */
export function validateStructuredOutput(schema, value, path = '$') {
  /** @type {Array<{ path: string, keyword: string, message: string }>} */
  const errors = [];

  if (!schema || typeof schema !== 'object') {
    return { valid: true, errors };
  }

  if (schema.type !== undefined && !matchesType(value, schema.type)) {
    errors.push({
      path,
      keyword: 'type',
      message: `Expected type ${JSON.stringify(schema.type)}, got ${getJsonType(value)}`,
    });
    return { valid: false, errors };
  }

  if (Array.isArray(schema.enum)) {
    const matched = schema.enum.some((candidate) => Object.is(candidate, value) || JSON.stringify(candidate) === JSON.stringify(value));
    if (!matched) {
      errors.push({
        path,
        keyword: 'enum',
        message: `Value ${JSON.stringify(value)} is not in enum ${JSON.stringify(schema.enum)}`,
      });
    }
  }

  if (Array.isArray(schema.anyOf)) {
    const passed = schema.anyOf.some((sub) => validateStructuredOutput(sub, value, path).valid);
    if (!passed) {
      errors.push({
        path,
        keyword: 'anyOf',
        message: 'Value did not satisfy any schema branch in anyOf',
      });
    }
  }

  if (typeof value === 'string') {
    if (typeof schema.minLength === 'number' && value.length < schema.minLength) {
      errors.push({
        path,
        keyword: 'minLength',
        message: `String length ${value.length} < minLength ${schema.minLength}`,
      });
    }
    if (typeof schema.maxLength === 'number' && value.length > schema.maxLength) {
      errors.push({
        path,
        keyword: 'maxLength',
        message: `String length ${value.length} > maxLength ${schema.maxLength}`,
      });
    }
    if (typeof schema.pattern === 'string') {
      const re = new RegExp(schema.pattern);
      if (!re.test(value)) {
        errors.push({
          path,
          keyword: 'pattern',
          message: `String did not match pattern ${schema.pattern}`,
        });
      }
    }
  }

  if (typeof value === 'number') {
    if (typeof schema.minimum === 'number' && value < schema.minimum) {
      errors.push({
        path,
        keyword: 'minimum',
        message: `Number ${value} < minimum ${schema.minimum}`,
      });
    }
    if (typeof schema.maximum === 'number' && value > schema.maximum) {
      errors.push({
        path,
        keyword: 'maximum',
        message: `Number ${value} > maximum ${schema.maximum}`,
      });
    }
  }

  if (Array.isArray(value)) {
    if (typeof schema.minItems === 'number' && value.length < schema.minItems) {
      errors.push({
        path,
        keyword: 'minItems',
        message: `Array length ${value.length} < minItems ${schema.minItems}`,
      });
    }
    if (typeof schema.maxItems === 'number' && value.length > schema.maxItems) {
      errors.push({
        path,
        keyword: 'maxItems',
        message: `Array length ${value.length} > maxItems ${schema.maxItems}`,
      });
    }
    if (schema.items && typeof schema.items === 'object') {
      for (let i = 0; i < value.length; i += 1) {
        const sub = validateStructuredOutput(schema.items, value[i], `${path}[${i}]`);
        errors.push(...sub.errors);
      }
    }
  }

  if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
    const obj = /** @type {Record<string, unknown>} */ (value);
    if (Array.isArray(schema.required)) {
      for (const reqKey of schema.required) {
        if (!Object.prototype.hasOwnProperty.call(obj, reqKey) || obj[reqKey] === undefined) {
          errors.push({
            path: `${path}.${reqKey}`,
            keyword: 'required',
            message: `Missing required property "${reqKey}"`,
          });
        }
      }
    }

    const props = schema.properties || {};
    for (const [key, val] of Object.entries(obj)) {
      if (Object.prototype.hasOwnProperty.call(props, key)) {
        const sub = validateStructuredOutput(props[key], val, `${path}.${key}`);
        errors.push(...sub.errors);
      } else if (schema.additionalProperties === false) {
        errors.push({
          path: `${path}.${key}`,
          keyword: 'additionalProperties',
          message: `Unexpected additional property "${key}"`,
        });
      }
    }
  }

  return {
    valid: errors.length === 0,
    errors,
  };
}

/**
 * Validates and asserts a payload matches schema, throwing SchemaValidationError if invalid.
 * @template T
 * @param {object} schema
 * @param {T} value
 * @param {string} [label]
 * @returns {T}
 */
export function assertStructuredOutput(schema, value, label = 'tool_output') {
  const result = validateStructuredOutput(schema, value, '$');
  if (!result.valid) {
    const summary = result.errors
      .slice(0, 4)
      .map((e) => `${e.path}: ${e.message}`)
      .join('; ');
    throw new SchemaValidationError(`Structured output validation failed for ${label}: ${summary}`, result.errors);
  }
  return value;
}
