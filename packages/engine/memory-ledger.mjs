/**
 * Shared Immutable / Diffed Memory Ledger across specialist DAG nodes.
 * Every state write creates a versioned immutable snapshot, structured change diff,
 * and SHA-256 state hash so Human Checkpoints can serialize & inspect state safely.
 */

import { sha256Hex } from './crypto.mjs';

/**
 * Produces a concise preview string for diffs without bloating trace logs.
 * @param {unknown} val
 * @returns {string}
 */
function summarizeValue(val) {
  if (val === undefined) return 'undefined';
  const json = JSON.stringify(val);
  if (!json) return String(val);
  return json.length > 140 ? `${json.slice(0, 137)}...` : json;
}

/**
 * Versioned shared memory ledger with immutable snapshots and structured diffs.
 */
export class MemoryLedger {
  /**
   * @param {{
   *   state?: Record<string, unknown>,
   *   commits?: Array<object>,
   *   stateHash?: string
   * }} [initial]
   */
  constructor(initial = {}) {
    /** @type {Record<string, unknown>} */
    this.state = initial.state ? structuredClone(initial.state) : {};
    /** @type {Array<object>} */
    this.commits = initial.commits ? structuredClone(initial.commits) : [];
    this.stateHash = initial.stateHash || '';
  }

  /**
   * Initializes an empty MemoryLedger with genesis stateHash.
   * @returns {Promise<MemoryLedger>}
   */
  static async create() {
    const ledger = new MemoryLedger();
    ledger.stateHash = await sha256Hex(ledger.state);
    return ledger;
  }

  /**
   * Restores a serialized MemoryLedger snapshot.
   * @param {ReturnType<MemoryLedger['serialize']>} snapshot
   * @returns {MemoryLedger}
   */
  static fromSnapshot(snapshot) {
    return new MemoryLedger({
      state: snapshot.state,
      commits: snapshot.commits,
      stateHash: snapshot.stateHash,
    });
  }

  /**
   * Returns an immutable deep clone of a namespace or the entire ledger state.
   * @param {string} [namespace]
   * @returns {unknown}
   */
  read(namespace) {
    if (!namespace) {
      return structuredClone(this.state);
    }
    return structuredClone(this.state[namespace]);
  }

  /**
   * Commits a namespace update atomically, computing field-level hashes & diffs.
   * @param {{ authorNode: string, namespace: string, value: unknown, ts: number }} params
   * @returns {Promise<object>}
   */
  async commit({ authorNode, namespace, value, ts }) {
    const prevValue = this.state[namespace];
    const nextValue = structuredClone(value);
    const op = prevValue === undefined ? 'add' : 'replace';

    const prevHash = prevValue === undefined ? null : await sha256Hex(prevValue);
    const nextHash = await sha256Hex(nextValue);

    const nextState = structuredClone(this.state);
    nextState[namespace] = nextValue;
    const nextStateHash = await sha256Hex(nextState);

    const commitRecord = {
      version: this.commits.length + 1,
      ts,
      authorNode,
      namespace,
      stateHashBefore: this.stateHash,
      stateHashAfter: nextStateHash,
      changes: [
        {
          op,
          path: `/${namespace}`,
          prevHash,
          nextHash,
          prevPreview: summarizeValue(prevValue),
          nextPreview: summarizeValue(nextValue),
        },
      ],
    };

    this.state = nextState;
    this.stateHash = nextStateHash;
    this.commits.push(commitRecord);
    return structuredClone(commitRecord);
  }

  /**
   * Serializes state and diff history for checkpointing.
   */
  serialize() {
    return {
      version: this.commits.length,
      stateHash: this.stateHash,
      state: structuredClone(this.state),
      commits: structuredClone(this.commits),
    };
  }
}
