import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  verifyBundle,
  resumeCheckpoint,
  replayVerification,
  synthesizeExecutiveBrief,
} from '../packages/engine/index.mjs';
import { getFixture } from '../fixtures/index.mjs';

const ROOT = path.resolve(import.meta.dirname, '..');
const NODE_BIN = '/usr/local/bin/node';

describe('Human Checkpoint, Deterministic Replay, BYOK Synthesizer, CLI, and Zero-Drift Sync', () => {
  it('pauses at Human Checkpoint, serializes cleanly, and resumes with OVERRIDE_HOLD or CONFIRM_BLOCK', async () => {
    const incident = getFixture('incident-blast-triage');
    const paused = await verifyBundle(incident, { seed: 42, checkpointMode: 'auto' });

    assert.equal(paused.status, 'PAUSED_CHECKPOINT');
    assert.equal(paused.finalVerdict, 'CONDITIONAL_HOLD');
    assert.ok(paused.checkpoint);

    const serializedRoundTrip = JSON.parse(JSON.stringify(paused.checkpoint));
    const approved = await resumeCheckpoint(serializedRoundTrip, {
      decision: 'OVERRIDE_HOLD',
      reviewer: 'staff-sre-oncall',
      comment: 'CORS temporary wildcard verified safe without credentials',
    });

    assert.equal(approved.status, 'COMPLETED');
    assert.equal(approved.finalVerdict, 'APPROVED_WITH_OVERRIDE');
    assert.equal(approved.report.humanDecision.reviewer, 'staff-sre-oncall');

    const blocked = await resumeCheckpoint(serializedRoundTrip, {
      decision: 'CONFIRM_BLOCK',
      reviewer: 'sec-lead',
      comment: 'Do not ship wildcard CORS',
    });
    assert.equal(blocked.finalVerdict, 'BLOCKED');

    // Tampered checkpoint trace must be rejected before resuming
    const tampered = structuredClone(serializedRoundTrip);
    tampered.trace.events[0].payload.output.nodeCount = 99;
    await assert.rejects(
      () => resumeCheckpoint(tampered, { decision: 'OVERRIDE_HOLD' }),
      /integrity check failed/i
    );
  });

  it('produces byte-exact deterministic trace headHash parity across independent runs and replayVerification', async () => {
    const pay = getFixture('payment-gateway-v2');
    const runA = await verifyBundle(pay, { seed: 99, checkpointMode: 'auto' });
    const resA = await resumeCheckpoint(runA.checkpoint, {
      decision: 'CONFIRM_BLOCK',
      reviewer: 'release-bot',
      comment: 'Confirmed block',
    });

    const runB = await verifyBundle(pay, { seed: 99, checkpointMode: 'auto' });
    const resB = await resumeCheckpoint(runB.checkpoint, {
      decision: 'CONFIRM_BLOCK',
      reviewer: 'release-bot',
      comment: 'Confirmed block',
    });

    assert.equal(resA.report.trace.headHash, resB.report.trace.headHash);
    assert.equal(resA.report.memory.stateHash, resB.report.memory.stateHash);

    const replay = await replayVerification({
      trace: resA.report.trace,
      bundle: pay,
      recompute: true,
      options: { checkpointMode: 'auto' },
    });
    assert.equal(replay.ok, true);
    assert.equal(replay.chainValid, true);
    assert.equal(replay.parityMatch, true);
    assert.equal(replay.recomputedHeadHash, resA.report.trace.headHash);
  });

  it('synthesizes offline deterministic brief by default and supports mocked BYOK providers', async () => {
    const canary = await verifyBundle(getFixture('canary-checkout-v1_4'), { seed: 42, checkpointMode: 'auto' });
    const offlineBrief = await synthesizeExecutiveBrief({ report: canary.report });
    assert.equal(offlineBrief.mode, 'deterministic-offline');
    assert.ok(offlineBrief.text.includes('checkout-api'));
    assert.ok(offlineBrief.text.includes('PASS'));

    const mockFetch = async (url, init) => {
      assert.ok(String(url).includes('api.openai.com'));
      const headers = init.headers;
      assert.equal(headers.Authorization, 'Bearer test-ephemeral-only');
      return {
        ok: true,
        status: 200,
        json: async () => ({ choices: [{ message: { content: '- Canary PASS verified cleanly.' } }] }),
      };
    };

    const byokBrief = await synthesizeExecutiveBrief({
      report: canary.report,
      provider: 'openai',
      apiKey: 'test-ephemeral-only',
      fetchImpl: mockFetch,
    });
    assert.equal(byokBrief.mode, 'byok-llm');
    assert.ok(byokBrief.text.includes('Canary PASS'));
  });

  it('runs CLI verify -> resume -> replay --recompute end-to-end with zero drift', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'specguard-cli-'));
    try {
      const checkpointFile = path.join(tmpDir, 'chk.json');
      const traceFile = path.join(tmpDir, 'trace.json');

      const verifyOut = execFileSync(
        NODE_BIN,
        [
          path.join(ROOT, 'cli', 'specguard.mjs'),
          'verify',
          '--fixture',
          'incident-blast-triage',
          '--out-checkpoint',
          checkpointFile,
          '--json',
        ],
        { encoding: 'utf8' }
      );
      const parsedVerify = JSON.parse(verifyOut);
      assert.equal(parsedVerify.status, 'PAUSED_CHECKPOINT');
      assert.ok(fs.existsSync(checkpointFile));

      const resumeOut = execFileSync(
        NODE_BIN,
        [
          path.join(ROOT, 'cli', 'specguard.mjs'),
          'resume',
          '--checkpoint',
          checkpointFile,
          '--decision',
          'OVERRIDE_HOLD',
          '--reviewer',
          'cli-e2e',
          '--out-trace',
          traceFile,
          '--json',
        ],
        { encoding: 'utf8' }
      );
      const parsedResume = JSON.parse(resumeOut);
      assert.equal(parsedResume.finalVerdict, 'APPROVED_WITH_OVERRIDE');
      assert.ok(fs.existsSync(traceFile));

      const replayOut = execFileSync(
        NODE_BIN,
        [
          path.join(ROOT, 'cli', 'specguard.mjs'),
          'replay',
          '--trace',
          traceFile,
          '--fixture',
          'incident-blast-triage',
          '--recompute',
          '--json',
        ],
        { encoding: 'utf8' }
      );
      const parsedReplay = JSON.parse(replayOut);
      assert.equal(parsedReplay.ok, true);
      assert.equal(parsedReplay.parityMatch, true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('maintains zero byte-level drift between packages/engine + fixtures and docs/vendor', () => {
    const syncOut = execFileSync(NODE_BIN, [path.join(ROOT, 'scripts', 'sync-docs.mjs'), '--check'], {
      encoding: 'utf8',
    });
    assert.match(syncOut, /Sync check PASSED/);
  });

  it('executes CLI chaos-bench cleanly and returns deterministic parity', () => {
    const benchOut = execFileSync(
      NODE_BIN,
      [path.join(ROOT, 'cli', 'specguard.mjs'), 'chaos-bench', '--json'],
      { encoding: 'utf8' }
    );
    const parsed = JSON.parse(benchOut);
    assert.equal(parsed.scenarioCount, 7);
    const parity = parsed.scenarios.find((s) => s.scenario === 'deterministic-trace-parity');
    assert.equal(parity.allHashesIdentical, true);
    const cb = parsed.scenarios.find((s) => s.scenario === 'circuit-breaker-lifecycle');
    assert.equal(cb.finalState, 'CLOSED');
    assert.equal(cb.shortCircuited, true);
  });
});
