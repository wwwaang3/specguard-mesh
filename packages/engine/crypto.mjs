/**
 * Universal deterministic canonical serialization and SHA-256 hash-chained trace ledger.
 * Runs identically in Node.js (globalThis.crypto.subtle) and modern browsers.
 */

const textEncoder = new TextEncoder();

/**
 * Serializes any JSON-compatible value into deterministic canonical JSON
 * with lexicographically sorted object keys.
 * @param {unknown} value
 * @param {WeakSet<object>} [seen]
 * @returns {string}
 */
export function canonicalJson(value, seen = new WeakSet()) {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') {
    return JSON.stringify(value);
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      return 'null';
    }
    return Object.is(value, -0) ? '0' : JSON.stringify(value);
  }
  if (typeof value === 'undefined' || typeof value === 'function' || typeof value === 'symbol') {
    return 'null';
  }
  if (typeof value === 'object') {
    if (seen.has(value)) {
      throw new TypeError('Circular reference encountered during canonicalJson serialization');
    }
    seen.add(value);
    if (Array.isArray(value)) {
      const items = value.map((item) => canonicalJson(item, seen));
      seen.delete(value);
      return `[${items.join(',')}]`;
    }
    const keys = Object.keys(value)
      .filter((key) => typeof value[key] !== 'undefined' && typeof value[key] !== 'function' && typeof value[key] !== 'symbol')
      .sort();
    const pairs = keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key], seen)}`);
    seen.delete(value);
    return `{${pairs.join(',')}}`;
  }
  return 'null';
}

/**
 * Computes lowercase SHA-256 hex digest using Web Crypto API.
 * @param {string | unknown} input
 * @returns {Promise<string>}
 */
export async function sha256Hex(input) {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('Web Crypto subtle API is unavailable in this runtime');
  }
  const normalized = typeof input === 'string' ? input : canonicalJson(input);
  const bytes = textEncoder.encode(normalized);
  const digest = await subtle.digest('SHA-256', bytes);
  const view = new Uint8Array(digest);
  let hex = '';
  for (let i = 0; i < view.length; i += 1) {
    hex += view[i].toString(16).padStart(2, '0');
  }
  return hex;
}

/**
 * Computes deterministic trace header hash (genesis hash).
 * @param {{ version?: string, runId: string, bundleHash: string, policyHash: string, seed: number }} header
 * @returns {Promise<string>}
 */
export async function computeGenesisHash(header) {
  return sha256Hex({
    version: header.version || '1.0',
    runId: header.runId,
    bundleHash: header.bundleHash,
    policyHash: header.policyHash,
    seed: header.seed,
  });
}

/**
 * Append-only SHA-256 hash-chained execution trace ledger.
 */
export class TraceLedger {
  /**
   * @param {{
   *   version?: string,
   *   runId: string,
   *   bundleHash: string,
   *   policyHash: string,
   *   seed: number,
   *   genesisHash: string,
   *   events?: Array<object>
   * }} params
   */
  constructor(params) {
    this.version = params.version || '1.0';
    this.runId = params.runId;
    this.bundleHash = params.bundleHash;
    this.policyHash = params.policyHash;
    this.seed = params.seed;
    this.genesisHash = params.genesisHash;
    this.events = Array.isArray(params.events) ? structuredClone(params.events) : [];
  }

  /**
   * @param {{ runId: string, bundleHash: string, policyHash: string, seed: number }} params
   * @returns {Promise<TraceLedger>}
   */
  static async create(params) {
    const genesisHash = await computeGenesisHash({
      version: '1.0',
      runId: params.runId,
      bundleHash: params.bundleHash,
      policyHash: params.policyHash,
      seed: params.seed,
    });
    return new TraceLedger({ ...params, version: '1.0', genesisHash, events: [] });
  }

  /**
   * @param {ReturnType<TraceLedger['toJSON']>} serialized
   * @returns {TraceLedger}
   */
  static fromJSON(serialized) {
    return new TraceLedger({
      version: serialized.version || '1.0',
      runId: serialized.runId,
      bundleHash: serialized.bundleHash,
      policyHash: serialized.policyHash,
      seed: serialized.seed,
      genesisHash: serialized.genesisHash,
      events: serialized.events || [],
    });
  }

  /**
   * Returns current head hash of the ledger.
   * @returns {string}
   */
  get headHash() {
    if (this.events.length === 0) {
      return this.genesisHash;
    }
    return this.events[this.events.length - 1].eventHash;
  }

  /**
   * Appends a trace event and links its SHA-256 hash to the previous event.
   * @param {{ nodeId: string, kind: string, payload: unknown, ts: number }} entry
   * @returns {Promise<object>}
   */
  async append({ nodeId, kind, payload, ts }) {
    const seq = this.events.length;
    const prevHash = this.headHash;
    const clonedPayload = structuredClone(payload ?? {});
    const payloadHash = await sha256Hex(clonedPayload);
    const eventHash = await sha256Hex({
      seq,
      ts,
      nodeId,
      kind,
      payloadHash,
      prevHash,
    });

    const record = {
      seq,
      ts,
      nodeId,
      kind,
      payloadHash,
      prevHash,
      eventHash,
      payload: clonedPayload,
    };
    this.events.push(record);
    return record;
  }

  /**
   * Serializes the full trace ledger.
   */
  toJSON() {
    return {
      version: this.version,
      runId: this.runId,
      bundleHash: this.bundleHash,
      policyHash: this.policyHash,
      seed: this.seed,
      genesisHash: this.genesisHash,
      headHash: this.headHash,
      eventCount: this.events.length,
      events: structuredClone(this.events),
    };
  }
}

/**
 * Verifies every link and payload hash in a serialized TraceLedger.
 * @param {ReturnType<TraceLedger['toJSON']>} trace
 * @returns {Promise<{
 *   valid: boolean,
 *   eventCount: number,
 *   genesisHash: string,
 *   headHash: string | null,
 *   failedAtSeq?: number,
 *   reason?: string,
 *   expected?: string,
 *   actual?: string
 * }>}
 */
export async function verifyTraceChain(trace) {
  if (!trace || typeof trace !== 'object' || !Array.isArray(trace.events)) {
    return {
      valid: false,
      eventCount: 0,
      genesisHash: '',
      headHash: null,
      failedAtSeq: -1,
      reason: 'Trace object missing events array',
    };
  }

  const expectedGenesis = await computeGenesisHash({
    version: trace.version || '1.0',
    runId: trace.runId,
    bundleHash: trace.bundleHash,
    policyHash: trace.policyHash,
    seed: trace.seed,
  });

  if (trace.genesisHash !== expectedGenesis) {
    return {
      valid: false,
      eventCount: trace.events.length,
      genesisHash: trace.genesisHash || '',
      headHash: null,
      failedAtSeq: -1,
      reason: 'Genesis hash mismatch against trace header',
      expected: expectedGenesis,
      actual: trace.genesisHash,
    };
  }

  let expectedPrev = expectedGenesis;
  for (let i = 0; i < trace.events.length; i += 1) {
    const evt = trace.events[i];
    if (evt.seq !== i) {
      return {
        valid: false,
        eventCount: trace.events.length,
        genesisHash: expectedGenesis,
        headHash: expectedPrev,
        failedAtSeq: i,
        reason: `Sequence index mismatch at ${i}`,
        expected: String(i),
        actual: String(evt.seq),
      };
    }

    if (evt.prevHash !== expectedPrev) {
      return {
        valid: false,
        eventCount: trace.events.length,
        genesisHash: expectedGenesis,
        headHash: expectedPrev,
        failedAtSeq: i,
        reason: `Broken prevHash link at seq ${i}`,
        expected: expectedPrev,
        actual: evt.prevHash,
      };
    }

    const expectedPayloadHash = await sha256Hex(evt.payload ?? {});
    if (evt.payloadHash !== expectedPayloadHash) {
      return {
        valid: false,
        eventCount: trace.events.length,
        genesisHash: expectedGenesis,
        headHash: expectedPrev,
        failedAtSeq: i,
        reason: `Payload hash tamper detected at seq ${i}`,
        expected: expectedPayloadHash,
        actual: evt.payloadHash,
      };
    }

    const expectedEventHash = await sha256Hex({
      seq: evt.seq,
      ts: evt.ts,
      nodeId: evt.nodeId,
      kind: evt.kind,
      payloadHash: expectedPayloadHash,
      prevHash: expectedPrev,
    });
    if (evt.eventHash !== expectedEventHash) {
      return {
        valid: false,
        eventCount: trace.events.length,
        genesisHash: expectedGenesis,
        headHash: expectedPrev,
        failedAtSeq: i,
        reason: `Event hash mismatch at seq ${i}`,
        expected: expectedEventHash,
        actual: evt.eventHash,
      };
    }

    expectedPrev = expectedEventHash;
  }

  if (trace.headHash && trace.headHash !== expectedPrev) {
    return {
      valid: false,
      eventCount: trace.events.length,
      genesisHash: expectedGenesis,
      headHash: expectedPrev,
      failedAtSeq: trace.events.length - 1,
      reason: 'Recorded headHash does not match computed tail eventHash',
      expected: expectedPrev,
      actual: trace.headHash,
    };
  }

  return {
    valid: true,
    eventCount: trace.events.length,
    genesisHash: expectedGenesis,
    headHash: expectedPrev,
  };
}
