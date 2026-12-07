import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  canonicalJson,
  sha256Hex,
  TraceLedger,
  verifyTraceChain,
  MemoryLedger,
  computeTopologicalWaves,
  planVerificationDag,
  runBoundedPool,
  DagValidationError,
} from '../packages/engine/index.mjs';

describe('DAG Scheduler, Planner, Crypto Ledger, and Memory Ledger', () => {
  it('computes deterministic topological waves and rejects cycles/missing deps', () => {
    const { orderedIds, waves } = computeTopologicalWaves([
      { id: 'gatekeeper', dependencies: ['probe'] },
      { id: 'probe', dependencies: ['contract', 'security'] },
      { id: 'contract', dependencies: ['planner'] },
      { id: 'security', dependencies: ['planner'] },
      { id: 'planner', dependencies: [] },
    ]);
    assert.deepEqual(waves, [['planner'], ['contract', 'security'], ['probe'], ['gatekeeper']]);
    assert.equal(orderedIds[0], 'planner');
    assert.equal(orderedIds[orderedIds.length - 1], 'gatekeeper');

    assert.throws(
      () =>
        computeTopologicalWaves([
          { id: 'a', dependencies: ['b'] },
          { id: 'b', dependencies: ['a'] },
        ]),
      (err) => err instanceof DagValidationError && err.code === 'DAG_CYCLE'
    );

    assert.throws(
      () => computeTopologicalWaves([{ id: 'a', dependencies: ['missing'] }]),
      (err) => err instanceof DagValidationError && err.code === 'DAG_MISSING_DEP'
    );
  });

  it('enforces bounded concurrency while running independent parallel tasks concurrently', async () => {
    let active = 0;
    let maxObserved = 0;
    const { results, maxActiveObserved } = await runBoundedPool([1, 2, 3, 4, 5], 2, async (n) => {
      active += 1;
      maxObserved = Math.max(maxObserved, active);
      await new Promise((r) => setTimeout(r, 8));
      active -= 1;
      return n * 10;
    });
    assert.deepEqual(results, [10, 20, 30, 40, 50]);
    assert.equal(maxObserved, 2);
    assert.equal(maxActiveObserved, 2);
  });

  it('Planner Agent dynamically tailors DAG stages to bundle contents', () => {
    const partialPlan = planVerificationDag({
      serviceName: 'schema-only',
      candidateSpec: { type: 'object' },
    });
    const partialIds = partialPlan.nodes.map((n) => n.id);
    assert.ok(partialIds.includes('planner'));
    assert.ok(partialIds.includes('contract_diff'));
    assert.ok(!partialIds.includes('security_audit'));
    assert.ok(!partialIds.includes('slo_blast_radius'));
    assert.equal(partialIds[partialIds.length - 1], 'gatekeeper');
  });

  it('produces identical SHA-256 hashes under canonicalJson key reordering', async () => {
    const a = { z: 1, nested: { b: true, a: [3, 2, 1] }, a: 'hello' };
    const b = { a: 'hello', nested: { a: [3, 2, 1], b: true }, z: 1 };
    assert.equal(canonicalJson(a), canonicalJson(b));
    assert.equal(await sha256Hex(a), await sha256Hex(b));
  });

  it('verifies hash-chained TraceLedger and detects payload or link tampering', async () => {
    const ledger = await TraceLedger.create({
      runId: 'run-test-1',
      bundleHash: 'a'.repeat(64),
      policyHash: 'b'.repeat(64),
      seed: 42,
    });
    await ledger.append({ nodeId: 'planner', kind: 'STAGE_COMPLETED', payload: { ok: true, count: 1 }, ts: 1000 });
    await ledger.append({ nodeId: 'contract_diff', kind: 'STAGE_COMPLETED', payload: { ok: true, count: 2 }, ts: 1020 });

    const serialized = ledger.toJSON();
    const validResult = await verifyTraceChain(serialized);
    assert.equal(validResult.valid, true);
    assert.equal(validResult.eventCount, 2);

    // Tamper payload at seq 0
    const tamperedPayload = structuredClone(serialized);
    tamperedPayload.events[0].payload.count = 999;
    const payloadCheck = await verifyTraceChain(tamperedPayload);
    assert.equal(payloadCheck.valid, false);
    assert.equal(payloadCheck.failedAtSeq, 0);

    // Tamper prevHash at seq 1
    const tamperedLink = structuredClone(serialized);
    tamperedLink.events[1].prevHash = 'f'.repeat(64);
    const linkCheck = await verifyTraceChain(tamperedLink);
    assert.equal(linkCheck.valid, false);
    assert.equal(linkCheck.failedAtSeq, 1);
  });

  it('tracks immutable snapshots and structured diffs in MemoryLedger', async () => {
    const mem = await MemoryLedger.create();
    const c1 = await mem.commit({ authorNode: 'planner', namespace: 'plan', value: { nodes: 6 }, ts: 100 });
    const c2 = await mem.commit({ authorNode: 'contract_diff', namespace: 'contracts', value: { breaking: 2 }, ts: 110 });
    const c3 = await mem.commit({ authorNode: 'contract_diff', namespace: 'contracts', value: { breaking: 0 }, ts: 120 });

    assert.equal(c1.changes[0].op, 'add');
    assert.equal(c3.changes[0].op, 'replace');
    assert.notEqual(c2.stateHashAfter, c3.stateHashAfter);

    const restored = MemoryLedger.fromSnapshot(mem.serialize());
    assert.equal(restored.stateHash, mem.stateHash);
    assert.deepEqual(restored.read('contracts'), { breaking: 0 });
  });
});
