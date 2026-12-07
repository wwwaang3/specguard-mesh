#!/usr/bin/env node
/**
 * SpecGuard Mesh CLI Entrypoint.
 * Subcommands: verify, resume, replay, chaos-bench
 */

import fs from 'node:fs';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import {
  verifyBundle,
  resumeCheckpoint,
  replayVerification,
  synthesizeExecutiveBrief,
  ResilienceMesh,
  createDeterministicClock,
  CONTRACT_DIFF_OUTPUT_SCHEMA,
} from '../packages/engine/index.mjs';
import { getFixture, listFixtures } from '../fixtures/index.mjs';

function parseArgs(argv) {
  const positionals = [];
  /** @type {Record<string, string | boolean>} */
  const flags = {};

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg.startsWith('--')) {
      const eq = arg.indexOf('=');
      if (eq !== -1) {
        flags[arg.slice(2, eq)] = arg.slice(eq + 1);
      } else {
        const key = arg.slice(2);
        const next = argv[i + 1];
        if (next !== undefined && !next.startsWith('--')) {
          flags[key] = next;
          i += 1;
        } else {
          flags[key] = true;
        }
      }
    } else {
      positionals.push(arg);
    }
  }
  return { command: positionals[0] || 'help', positionals, flags };
}

function loadBundleArg(fixtureArg) {
  const target = String(fixtureArg || 'payment-gateway-v2');
  const resolved = path.resolve(process.cwd(), target);
  if (fs.existsSync(resolved) && fs.statSync(resolved).isFile()) {
    return JSON.parse(fs.readFileSync(resolved, 'utf8'));
  }
  return getFixture(target);
}

function printHelp() {
  const fixtures = listFixtures().map((f) => `  - ${f.id}: ${f.title}`).join('\n');
  console.log(`SpecGuard Mesh CLI v1.0.0

Usage:
  node cli/specguard.mjs <command> [options]

Commands:
  verify       Run multi-agent DAG verification over a release/incident bundle
  resume       Resume a serialized Human Checkpoint with a signed decision
  replay       Verify a deterministic SHA-256 execution trace (and optional recompute parity)
  chaos-bench  Execute deterministic resilience & chaos engineering benchmark suite

Options (verify):
  --fixture <id|path>         Built-in fixture ID or JSON file path (default: payment-gateway-v2)
  --checkpoint-mode <mode>    auto | always | never (default: auto)
  --decision <choice>         APPROVE_RELEASE | OVERRIDE_HOLD | CONFIRM_BLOCK | REQUEST_ROLLBACK
  --reviewer <name>           Reviewer identity for checkpoint decision
  --comment <text>            Reviewer comment
  --seed <int>                Deterministic PRNG seed (default: 42)
  --concurrency <int>         Bounded DAG concurrency (default: 3)
  --timeout-ms <int>          Per-stage AbortController latency budget (default: 1200)
  --fault <json>              Per-tool fault injection JSON
  --out-trace <path>          Write deterministic SHA-256 trace JSON
  --out-checkpoint <path>     Write serialized checkpoint JSON when paused
  --llm-provider <provider>   Optional BYOK brief: none | openai | anthropic | gemini
  --llm-key <key>             Ephemeral BYOK API key (never saved)
  --json                      Print structured JSON output

Options (resume):
  --checkpoint <path>         Serialized checkpoint JSON path
  --decision <choice>         APPROVE_RELEASE | OVERRIDE_HOLD | CONFIRM_BLOCK | REQUEST_ROLLBACK
  --reviewer <name>           Reviewer identity
  --comment <text>            Audit comment
  --out-trace <path>          Write completed trace JSON
  --json                      Print structured JSON output

Options (replay):
  --trace <path>              Trace JSON file path
  --fixture <id|path>         Bundle for deterministic recomputation parity check
  --recompute                 Re-run deterministically and verify headHash equality
  --fault <json>              Fault JSON used during original run (if any)
  --json                      Print structured JSON output

Options (chaos-bench):
  --seed <int>                Seed for deterministic PRNG & chaos scenarios (default: 42)
  --iterations <int>          Parity check iterations (default: 5)
  --json                      Print structured JSON benchmark results

Built-in Fixtures:
${fixtures}`);
}

function formatHumanReport(result, brief) {
  const { report, status, finalVerdict, checkpoint } = result;
  const lines = [];
  lines.push(`=== SpecGuard Mesh Verification [${report.runId}] ===`);
  lines.push(`Service: ${report.bundleMeta.serviceName} (${report.bundleMeta.candidateVersion})`);
  lines.push(`Status: ${status} | Verdict: ${finalVerdict} | Composite Risk: ${report.gatekeeper.compositeRiskScore}/100`);
  lines.push(`DAG Waves: ${report.dag.waves.map((w) => `[${w.join(', ')}]`).join(' -> ')} (maxConcurrency=${report.dag.maxConcurrencyObserved}/${report.dag.maxConcurrencyConfigured})`);
  lines.push('');
  lines.push('Stage Telemetry:');
  for (const node of report.dag.nodes) {
    const errPart = node.error ? ` (${node.error.code}: ${node.error.message})` : '';
    lines.push(`  - ${node.id.padEnd(18)} ${node.status.padEnd(10)} attempts=${node.attempts} dur=${node.durationMs}ms${errPart}`);
  }
  lines.push('');
  if (report.specialists.contractDiff) {
    const c = report.specialists.contractDiff;
    lines.push(`Contract Diff: breaking=${c.breakingCount}, warnings=${c.warningCount}, additive=${c.nonBreakingCount}, risk=${c.riskScore}/100`);
  }
  if (report.specialists.securityAudit) {
    const s = report.specialists.securityAudit;
    lines.push(`Security Audit: CRITICAL=${s.criticalCount}, HIGH=${s.highCount}, MEDIUM=${s.mediumCount}, regressions=${s.regressionCount}, risk=${s.riskScore}/100`);
  }
  if (report.specialists.sloBlast) {
    const l = report.specialists.sloBlast;
    lines.push(`SLO & Blast Radius: score=${l.blastRadiusScore}/100, dependents=${l.transitiveDependents.length}, p99Headroom=${l.latencyHeadroomMs}ms, canaryReady=${l.canaryReady}`);
  }
  lines.push('');
  lines.push('Circuit Breakers:');
  for (const cb of Object.values(report.resilience.circuitBreakers || {})) {
    lines.push(`  - ${cb.toolName.padEnd(28)} state=${cb.state} ok=${cb.totalSuccesses} fail=${cb.totalFailures} shortCircuits=${cb.shortCircuits}`);
  }
  if (checkpoint) {
    lines.push('');
    lines.push(`Human Checkpoint Paused [${checkpoint.checkpointId}]: ${checkpoint.reason}`);
    lines.push(`Allowed Decisions: ${checkpoint.allowedDecisions.join(', ')}`);
  }
  lines.push('');
  lines.push(`Trace Chain: events=${report.trace.eventCount} | genesis=${report.trace.genesisHash.slice(0, 16)}... | head=${report.trace.headHash.slice(0, 16)}...`);
  if (brief) {
    lines.push('');
    lines.push(brief.text);
  }
  return lines.join('\n');
}

async function handleVerify(flags) {
  const bundle = loadBundleArg(flags.fixture);
  const faults = typeof flags.fault === 'string' ? JSON.parse(flags.fault) : {};
  const result = await verifyBundle(bundle, {
    seed: flags.seed !== undefined ? Number(flags.seed) : 42,
    maxConcurrency: flags.concurrency !== undefined ? Number(flags.concurrency) : 3,
    checkpointMode: typeof flags['checkpoint-mode'] === 'string' ? flags['checkpoint-mode'] : 'auto',
    autoDecision: typeof flags.decision === 'string' ? flags.decision : undefined,
    reviewer: typeof flags.reviewer === 'string' ? flags.reviewer : undefined,
    comment: typeof flags.comment === 'string' ? flags.comment : undefined,
    stageTimeoutMs: flags['timeout-ms'] !== undefined ? Number(flags['timeout-ms']) : 1200,
    faults,
  });

  if (typeof flags['out-trace'] === 'string') {
    fs.writeFileSync(path.resolve(process.cwd(), flags['out-trace']), JSON.stringify(result.report.trace, null, 2));
  }
  if (typeof flags['out-checkpoint'] === 'string' && result.checkpoint) {
    fs.writeFileSync(path.resolve(process.cwd(), flags['out-checkpoint']), JSON.stringify(result.checkpoint, null, 2));
  }

  const brief = await synthesizeExecutiveBrief({
    report: result.report,
    provider: typeof flags['llm-provider'] === 'string' ? flags['llm-provider'] : 'none',
    apiKey: typeof flags['llm-key'] === 'string' ? flags['llm-key'] : '',
  });

  if (flags.json) {
    console.log(JSON.stringify({ ...result, brief }, null, 2));
    return;
  }
  console.log(formatHumanReport(result, brief));
}

async function handleResume(flags) {
  if (typeof flags.checkpoint !== 'string') {
    throw new Error('Missing required --checkpoint <path>');
  }
  if (typeof flags.decision !== 'string') {
    throw new Error('Missing required --decision <choice>');
  }
  const checkpoint = JSON.parse(fs.readFileSync(path.resolve(process.cwd(), flags.checkpoint), 'utf8'));
  const result = await resumeCheckpoint(checkpoint, {
    decision: flags.decision,
    reviewer: typeof flags.reviewer === 'string' ? flags.reviewer : 'cli-reviewer',
    comment: typeof flags.comment === 'string' ? flags.comment : '',
  });
  if (typeof flags['out-trace'] === 'string') {
    fs.writeFileSync(path.resolve(process.cwd(), flags['out-trace']), JSON.stringify(result.report.trace, null, 2));
  }
  if (flags.json) {
    console.log(JSON.stringify(result, null, 2));
    return;
  }
  console.log(formatHumanReport(result, null));
}

async function handleReplay(flags) {
  if (typeof flags.trace !== 'string') {
    throw new Error('Missing required --trace <path>');
  }
  const trace = JSON.parse(fs.readFileSync(path.resolve(process.cwd(), flags.trace), 'utf8'));
  const bundle = flags.fixture ? loadBundleArg(flags.fixture) : undefined;
  const faults = typeof flags.fault === 'string' ? JSON.parse(flags.fault) : {};
  const replay = await replayVerification({
    trace,
    bundle,
    recompute: Boolean(flags.recompute),
    options: { faults, checkpointMode: flags['checkpoint-mode'] || 'auto' },
  });

  if (flags.json) {
    console.log(JSON.stringify(replay, null, 2));
  } else {
    console.log(`=== SpecGuard Trace Replay ===`);
    console.log(`Chain Valid: ${replay.chainValid} | Events: ${replay.chainVerification.eventCount}`);
    console.log(`Recorded Head Hash: ${replay.chainVerification.headHash}`);
    if (replay.recomputedHeadHash) {
      console.log(`Recomputed Head Hash: ${replay.recomputedHeadHash}`);
      console.log(`Deterministic Parity: ${replay.parityMatch}`);
    }
    if (!replay.ok) {
      console.error(`Replay Failure: ${replay.reason}`);
    }
  }
  if (!replay.ok) {
    process.exitCode = 1;
  }
}

async function handleChaosBench(flags) {
  const seed = flags.seed !== undefined ? Number(flags.seed) : 42;
  const iterations = flags.iterations !== undefined ? Number(flags.iterations) : 5;
  const wallStart = performance.now();

  const scenarios = [];

  // 1. Clean Canary PASS
  const t1 = performance.now();
  const canaryRun = await verifyBundle(getFixture('canary-checkout-v1_4'), { seed, checkpointMode: 'auto' });
  scenarios.push({
    scenario: 'baseline-canary-pass',
    verdict: canaryRun.finalVerdict,
    status: canaryRun.status,
    wallMs: Number((performance.now() - t1).toFixed(2)),
    traceHeadHash: canaryRun.report.trace.headHash,
  });

  // 2. Payment v2 BLOCK + Human Checkpoint Pause & Resume Parity
  const t2 = performance.now();
  const payPaused = await verifyBundle(getFixture('payment-gateway-v2'), { seed, checkpointMode: 'auto' });
  const payResumed = await resumeCheckpoint(payPaused.checkpoint, {
    decision: 'CONFIRM_BLOCK',
    reviewer: 'bench-sre',
    comment: 'Verified blocking regression',
  });
  scenarios.push({
    scenario: 'payment-v2-checkpoint-block',
    verdict: `${payPaused.finalVerdict} -> ${payResumed.finalVerdict}`,
    status: `${payPaused.status} -> ${payResumed.status}`,
    wallMs: Number((performance.now() - t2).toFixed(2)),
    traceHeadHash: payResumed.report.trace.headHash,
  });

  // 3. Transient 503 Recovery via Exponential Backoff + Seeded Jitter
  const t3 = performance.now();
  const retryRun = await verifyBundle(getFixture('canary-checkout-v1_4'), {
    seed,
    checkpointMode: 'never',
    faults: { 'schema.ast_parse_and_diff': { transientFailures: 2, errorStatus: 503 } },
  });
  const contractNode = retryRun.report.dag.nodes.find((n) => n.id === 'contract_diff');
  scenarios.push({
    scenario: 'transient-503-backoff-recovery',
    verdict: retryRun.finalVerdict,
    attempts: contractNode?.attempts,
    status: contractNode?.status,
    wallMs: Number((performance.now() - t3).toFixed(2)),
    traceHeadHash: retryRun.report.trace.headHash,
  });

  // 4. Circuit Breaker Lifecycle (CLOSED -> OPEN -> cooldown -> HALF_OPEN -> CLOSED)
  const t4 = performance.now();
  const clock = createDeterministicClock(1700000000000);
  const mesh = new ResilienceMesh({
    seed,
    clock,
    retry: { maxRetries: 0 },
    circuitBreaker: { failureThreshold: 3, cooldownMs: 2000, halfOpenSuccessThreshold: 1 },
    faults: { 'probe.tool': { hardOutage: true } },
  });
  const minimalSchema = { type: 'object', required: ['ok'], properties: { ok: { type: 'boolean' } } };
  for (let i = 0; i < 3; i += 1) {
    try {
      await mesh.invoke({
        nodeId: 'bench',
        toolName: 'probe.tool',
        input: {},
        outputSchema: minimalSchema,
        handler: async () => ({ ok: true }),
      });
    } catch {
      // expected failures opening circuit
    }
  }
  let shortCircuited = false;
  try {
    await mesh.invoke({
      nodeId: 'bench',
      toolName: 'probe.tool',
      input: {},
      outputSchema: minimalSchema,
      handler: async () => ({ ok: true }),
    });
  } catch (err) {
    shortCircuited = err.code === 'CIRCUIT_OPEN';
  }
  clock.advance(2100);
  mesh.faultInjector.clearRule('probe.tool');
  await mesh.invoke({
    nodeId: 'bench',
    toolName: 'probe.tool',
    input: {},
    outputSchema: minimalSchema,
    handler: async () => ({ ok: true }),
  });
  const cbSnap = mesh.getCircuitBreaker('probe.tool').snapshot();
  scenarios.push({
    scenario: 'circuit-breaker-lifecycle',
    finalState: cbSnap.state,
    shortCircuited,
    transitions: cbSnap.transitions.map((tr) => `${tr.from}->${tr.to}`),
    wallMs: Number((performance.now() - t4).toFixed(2)),
  });

  // 5. Rate-Limit Burst Throttling (Token Bucket)
  const t5 = performance.now();
  const rlClock = createDeterministicClock(1700000000000);
  const rlMesh = new ResilienceMesh({
    seed,
    clock: rlClock,
    retry: { maxRetries: 0 },
    rateLimiter: { capacity: 2, refillRatePerSec: 10, mode: 'wait', maxWaitMs: 2000 },
  });
  for (let i = 0; i < 5; i += 1) {
    await rlMesh.invoke({
      nodeId: 'rl-bench',
      toolName: 'burst.tool',
      input: { i },
      outputSchema: minimalSchema,
      handler: async () => ({ ok: true }),
    });
  }
  const rlSnap = rlMesh.getTokenBucket('burst.tool').snapshot(rlClock.now());
  scenarios.push({
    scenario: 'token-bucket-burst-throttling',
    allowed: rlSnap.allowed,
    throttled: rlSnap.throttled,
    totalWaitMs: rlSnap.totalWaitMs,
    wallMs: Number((performance.now() - t5).toFixed(2)),
  });

  // 6. Latency Budget Abort + Malformed Output Schema Guard
  const t6 = performance.now();
  const failRun = await verifyBundle(getFixture('canary-checkout-v1_4'), {
    seed,
    checkpointMode: 'never',
    stageTimeoutMs: 60,
    retry: { maxRetries: 0 },
    faults: {
      'telemetry.slo_blast_probe': { latencySpikeMs: 200 },
      'schema.ast_parse_and_diff': { malformedOutput: true },
    },
  });
  const sloNode = failRun.report.dag.nodes.find((n) => n.id === 'slo_blast_radius');
  const diffNode = failRun.report.dag.nodes.find((n) => n.id === 'contract_diff');
  scenarios.push({
    scenario: 'timeout-and-schema-guard-fail-closed',
    verdict: failRun.finalVerdict,
    sloError: sloNode?.error?.code,
    contractError: diffNode?.error?.code,
    wallMs: Number((performance.now() - t6).toFixed(2)),
  });

  // 7. Deterministic Hash Parity across N repeated runs
  const t7 = performance.now();
  const hashes = [];
  for (let i = 0; i < iterations; i += 1) {
    const run = await verifyBundle(getFixture('payment-gateway-v2'), { seed, checkpointMode: 'never' });
    hashes.push(run.report.trace.headHash);
  }
  const allEqual = hashes.every((h) => h === hashes[0]);
  scenarios.push({
    scenario: 'deterministic-trace-parity',
    iterations,
    allHashesIdentical: allEqual,
    headHash: hashes[0],
    wallMs: Number((performance.now() - t7).toFixed(2)),
  });

  const totalWallMs = Number((performance.now() - wallStart).toFixed(2));
  const summary = { seed, totalWallMs, scenarioCount: scenarios.length, scenarios };

  if (flags.json) {
    console.log(JSON.stringify(summary, null, 2));
    return;
  }

  console.log(`=== SpecGuard Mesh Chaos & Resilience Benchmark (seed=${seed}) ===`);
  console.log(`Total Wall Time: ${totalWallMs}ms across ${scenarios.length} scenarios\n`);
  for (const sc of scenarios) {
    console.log(`* ${sc.scenario}: ${JSON.stringify(sc)}`);
  }
}

async function main() {
  const { command, flags } = parseArgs(process.argv.slice(2));
  if (flags.help || command === 'help' || command === '--help' || command === '-h') {
    printHelp();
    return;
  }
  if (command === 'verify') {
    await handleVerify(flags);
  } else if (command === 'resume') {
    await handleResume(flags);
  } else if (command === 'replay') {
    await handleReplay(flags);
  } else if (command === 'chaos-bench') {
    await handleChaosBench(flags);
  } else {
    console.error(`Unknown command "${command}". Run with --help for usage.`);
    process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error(`Error: ${err.message}`);
  process.exitCode = 1;
});
