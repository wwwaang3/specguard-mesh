import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  ResilienceMesh,
  createDeterministicClock,
  createSeededRng,
  computeBackoffDelay,
  validateStructuredOutput,
  verifyBundle,
} from '../packages/engine/index.mjs';
import { getFixture } from '../fixtures/index.mjs';

const SIMPLE_SCHEMA = {
  type: 'object',
  required: ['status', 'count'],
  additionalProperties: false,
  properties: {
    status: { type: 'string', enum: ['OK'] },
    count: { type: 'integer', minimum: 1 },
  },
};

describe('Chaos & Resilience Guardrail Runtime', () => {
  it('computes deterministic exponential backoff with seeded jitter', () => {
    const rngA = createSeededRng(777);
    const rngB = createSeededRng(777);
    const seqA = [1, 2, 3].map((attempt) =>
      computeBackoffDelay({ attempt, baseDelayMs: 50, maxDelayMs: 250, jitterRatio: 0.3, rng: rngA })
    );
    const seqB = [1, 2, 3].map((attempt) =>
      computeBackoffDelay({ attempt, baseDelayMs: 50, maxDelayMs: 250, jitterRatio: 0.3, rng: rngB })
    );
    assert.deepEqual(seqA, seqB);
    assert.equal(seqA[0].backoffMs, 50);
    assert.equal(seqA[1].backoffMs, 100);
    assert.equal(seqA[2].backoffMs, 200);
  });

  it('recovers from transient 503 faults via retry + exponential backoff', async () => {
    const clock = createDeterministicClock(1700000000000);
    const mesh = new ResilienceMesh({
      seed: 42,
      clock,
      retry: { maxRetries: 2, baseDelayMs: 25, maxDelayMs: 200, jitterRatio: 0.2 },
      faults: { 'demo.tool': { transientFailures: 2, errorStatus: 503 } },
    });

    const res = await mesh.invoke({
      nodeId: 'test',
      toolName: 'demo.tool',
      input: {},
      outputSchema: SIMPLE_SCHEMA,
      handler: async () => ({ status: 'OK', count: 1 }),
    });

    assert.equal(res.output.status, 'OK');
    assert.equal(res.telemetry.attemptCount, 3);
    assert.equal(res.telemetry.attempts[0].errorCode, 'TRANSIENT_HTTP_503');
    assert.equal(res.telemetry.attempts[1].errorCode, 'TRANSIENT_HTTP_503');
    assert.equal(res.telemetry.attempts[2].status, 'OK');
  });

  it('transitions Circuit Breaker through CLOSED -> OPEN -> HALF_OPEN -> OPEN -> HALF_OPEN -> CLOSED', async () => {
    const clock = createDeterministicClock(1700000000000);
    const mesh = new ResilienceMesh({
      seed: 10,
      clock,
      retry: { maxRetries: 0 },
      circuitBreaker: { failureThreshold: 2, cooldownMs: 1000, halfOpenSuccessThreshold: 1 },
      faults: { 'breaker.tool': { hardOutage: true } },
    });

    // 2 failures trip CLOSED -> OPEN
    for (let i = 0; i < 2; i += 1) {
      await assert.rejects(
        () =>
          mesh.invoke({
            nodeId: 'cb',
            toolName: 'breaker.tool',
            input: {},
            outputSchema: SIMPLE_SCHEMA,
            handler: async () => ({ status: 'OK', count: 1 }),
          }),
        (err) => err.code === 'HARD_OUTAGE'
      );
    }

    const cb = mesh.getCircuitBreaker('breaker.tool');
    assert.equal(cb.state, 'OPEN');

    // Immediate call short-circuits with CIRCUIT_OPEN
    await assert.rejects(
      () =>
        mesh.invoke({
          nodeId: 'cb',
          toolName: 'breaker.tool',
          input: {},
          outputSchema: SIMPLE_SCHEMA,
          handler: async () => ({ status: 'OK', count: 1 }),
        }),
      (err) => err.code === 'CIRCUIT_OPEN'
    );
    assert.equal(cb.shortCircuits, 1);

    // Advance past cooldown -> HALF_OPEN probe fails -> returns to OPEN
    clock.advance(1050);
    await assert.rejects(
      () =>
        mesh.invoke({
          nodeId: 'cb',
          toolName: 'breaker.tool',
          input: {},
          outputSchema: SIMPLE_SCHEMA,
          handler: async () => ({ status: 'OK', count: 1 }),
        }),
      (err) => err.code === 'HARD_OUTAGE'
    );
    assert.equal(cb.state, 'OPEN');

    // Clear fault, advance past cooldown -> HALF_OPEN probe succeeds -> CLOSED
    mesh.faultInjector.clearRule('breaker.tool');
    clock.advance(1050);
    const okRes = await mesh.invoke({
      nodeId: 'cb',
      toolName: 'breaker.tool',
      input: {},
      outputSchema: SIMPLE_SCHEMA,
      handler: async () => ({ status: 'OK', count: 2 }),
    });
    assert.equal(okRes.output.count, 2);
    assert.equal(cb.state, 'CLOSED');
    assert.deepEqual(
      cb.transitions.map((t) => `${t.from}->${t.to}`),
      ['CLOSED->OPEN', 'OPEN->HALF_OPEN', 'HALF_OPEN->OPEN', 'OPEN->HALF_OPEN', 'HALF_OPEN->CLOSED']
    );
  });

  it('enforces Token-Bucket rate limiter in wait and reject modes', async () => {
    // Wait mode
    const waitClock = createDeterministicClock(1700000000000);
    const waitMesh = new ResilienceMesh({
      clock: waitClock,
      retry: { maxRetries: 0 },
      rateLimiter: { capacity: 1, refillRatePerSec: 10, mode: 'wait', maxWaitMs: 1000 },
    });
    await waitMesh.invoke({
      nodeId: 'rl1',
      toolName: 'rl.wait',
      input: {},
      outputSchema: SIMPLE_SCHEMA,
      handler: async () => ({ status: 'OK', count: 1 }),
    });
    const second = await waitMesh.invoke({
      nodeId: 'rl1',
      toolName: 'rl.wait',
      input: {},
      outputSchema: SIMPLE_SCHEMA,
      handler: async () => ({ status: 'OK', count: 2 }),
    });
    assert.equal(second.telemetry.attempts[0].waitedForTokenMs, 100);
    assert.equal(waitMesh.getTokenBucket('rl.wait').stats.throttled, 1);

    // Reject mode
    const rejectClock = createDeterministicClock(1700000000000);
    const rejectMesh = new ResilienceMesh({
      clock: rejectClock,
      retry: { maxRetries: 0 },
      rateLimiter: { capacity: 1, refillRatePerSec: 5, mode: 'reject' },
    });
    await rejectMesh.invoke({
      nodeId: 'rl2',
      toolName: 'rl.reject',
      input: {},
      outputSchema: SIMPLE_SCHEMA,
      handler: async () => ({ status: 'OK', count: 1 }),
    });
    await assert.rejects(
      () =>
        rejectMesh.invoke({
          nodeId: 'rl2',
          toolName: 'rl.reject',
          input: {},
          outputSchema: SIMPLE_SCHEMA,
          handler: async () => ({ status: 'OK', count: 2 }),
        }),
      (err) => err.code === 'RATE_LIMITED'
    );
  });

  it('aborts stage exceeding latency budget with AbortController and rejects malformed tool schemas', async () => {
    const clock = createDeterministicClock(1700000000000);
    const mesh = new ResilienceMesh({
      clock,
      retry: { maxRetries: 0 },
      defaultLatencyBudgetMs: 50,
      faults: {
        'slow.tool': { latencySpikeMs: 250 },
        'bad.tool': { malformedOutput: true },
      },
    });

    await assert.rejects(
      () =>
        mesh.invoke({
          nodeId: 'slow',
          toolName: 'slow.tool',
          input: {},
          outputSchema: SIMPLE_SCHEMA,
          handler: async () => ({ status: 'OK', count: 1 }),
        }),
      (err) => err.code === 'ABORT_TIMEOUT'
    );

    await assert.rejects(
      () =>
        mesh.invoke({
          nodeId: 'bad',
          toolName: 'bad.tool',
          input: {},
          outputSchema: SIMPLE_SCHEMA,
          handler: async () => ({ status: 'OK', count: 1 }),
        }),
      (err) => err.code === 'SCHEMA_VALIDATION_ERROR'
    );

    const validation = validateStructuredOutput(SIMPLE_SCHEMA, { status: 'BAD', count: 0 });
    assert.equal(validation.valid, false);
    assert.equal(validation.errors.length, 2);
  });

  it('fails closed (BLOCK) in DAG verification when a specialist fails latency budget or schema validation', async () => {
    const run = await verifyBundle(getFixture('canary-checkout-v1_4'), {
      seed: 42,
      checkpointMode: 'never',
      stageTimeoutMs: 60,
      retry: { maxRetries: 0 },
      faults: {
        'telemetry.slo_blast_probe': { latencySpikeMs: 200 },
      },
    });

    assert.equal(run.finalVerdict, 'BLOCK');
    const sloNode = run.report.dag.nodes.find((n) => n.id === 'slo_blast_radius');
    assert.equal(sloNode.status, 'FAILED');
    assert.equal(sloNode.error.code, 'ABORT_TIMEOUT');
  });
});
