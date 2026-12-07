/**
 * DAG Scheduler, Planner Agent, Human Checkpoint Pause/Resume, and Replay Verifier.
 * Coordinates bounded-concurrency topological DAG execution, shared MemoryLedger commits,
 * ResilienceMesh middleware, and deterministic SHA-256 TraceLedger recording.
 */

import { sha256Hex, TraceLedger, verifyTraceChain } from './crypto.mjs';
import { MemoryLedger } from './memory-ledger.mjs';
import {
  ResilienceMesh,
  createDeterministicClock,
  createRealClock,
} from './resilience.mjs';
import { CONTRACT_DIFF_OUTPUT_SCHEMA, runContractDiffAgent } from './agents/contract-diff.mjs';
import { SECURITY_AUDIT_OUTPUT_SCHEMA, runSecurityAuditAgent } from './agents/security-policy.mjs';
import {
  SLO_BLAST_OUTPUT_SCHEMA,
  RESILIENCE_PROBE_OUTPUT_SCHEMA,
  runSloBlastAgent,
  runResilienceProbeAgent,
} from './agents/slo-analyzer.mjs';
import {
  DEFAULT_RELEASE_POLICY,
  GATEKEEPER_OUTPUT_SCHEMA,
  runGatekeeperAgent,
  resolveFinalOutcome,
} from './agents/gatekeeper.mjs';

export class DagValidationError extends Error {
  /**
   * @param {string} message
   * @param {string} [code]
   */
  constructor(message, code = 'DAG_VALIDATION_ERROR') {
    super(message);
    this.name = 'DagValidationError';
    this.code = code;
  }
}

export const PLANNER_OUTPUT_SCHEMA = {
  type: 'object',
  required: ['bundleHash', 'serviceName', 'candidateVersion', 'nodeCount', 'waveCount', 'nodes', 'waves'],
  additionalProperties: false,
  properties: {
    bundleHash: { type: 'string', minLength: 64 },
    serviceName: { type: 'string', minLength: 1 },
    candidateVersion: { type: 'string', minLength: 1 },
    nodeCount: { type: 'integer', minimum: 1 },
    waveCount: { type: 'integer', minimum: 1 },
    nodes: {
      type: 'array',
      items: {
        type: 'object',
        required: ['id', 'title', 'agent', 'toolName', 'dependencies', 'timeoutMs'],
        properties: {
          id: { type: 'string' },
          title: { type: 'string' },
          agent: { type: 'string' },
          toolName: { type: 'string' },
          dependencies: { type: 'array', items: { type: 'string' } },
          timeoutMs: { type: 'integer', minimum: 1 },
        },
      },
    },
    waves: {
      type: 'array',
      items: { type: 'array', items: { type: 'string' } },
    },
  },
};

/**
 * Validates DAG nodes for unique IDs, valid dependency edges, and acyclicity,
 * returning topological execution waves via Kahn's algorithm.
 * @param {Array<{ id: string, dependencies?: string[] }>} nodes
 * @returns {{ orderedIds: string[], waves: string[][] }}
 */
export function computeTopologicalWaves(nodes) {
  if (!Array.isArray(nodes) || nodes.length === 0) {
    throw new DagValidationError('DAG must contain at least one node', 'DAG_EMPTY');
  }

  /** @type {Map<string, { id: string, dependencies: string[] }>} */
  const byId = new Map();
  for (const node of nodes) {
    if (!node?.id) {
      throw new DagValidationError('Every DAG node must have a non-empty id', 'DAG_INVALID_NODE');
    }
    if (byId.has(node.id)) {
      throw new DagValidationError(`Duplicate DAG node id "${node.id}"`, 'DAG_DUPLICATE_NODE');
    }
    byId.set(node.id, {
      id: node.id,
      dependencies: Array.isArray(node.dependencies) ? [...node.dependencies] : [],
    });
  }

  /** @type {Map<string, number>} */
  const inDegree = new Map();
  /** @type {Map<string, string[]>} */
  const dependents = new Map();

  for (const [id, node] of byId.entries()) {
    inDegree.set(id, 0);
    dependents.set(id, []);
  }

  for (const [id, node] of byId.entries()) {
    for (const depId of node.dependencies) {
      if (depId === id) {
        throw new DagValidationError(`Self-dependency cycle on node "${id}"`, 'DAG_SELF_CYCLE');
      }
      if (!byId.has(depId)) {
        throw new DagValidationError(`Node "${id}" depends on unknown node "${depId}"`, 'DAG_MISSING_DEP');
      }
      inDegree.set(id, (inDegree.get(id) || 0) + 1);
      dependents.get(depId).push(id);
    }
  }

  let ready = [...inDegree.entries()]
    .filter(([, deg]) => deg === 0)
    .map(([id]) => id)
    .sort();

  const orderedIds = [];
  const waves = [];

  while (ready.length > 0) {
    waves.push([...ready]);
    const nextReady = [];
    for (const id of ready) {
      orderedIds.push(id);
      for (const childId of (dependents.get(id) || []).sort()) {
        const nextDeg = (inDegree.get(childId) || 0) - 1;
        inDegree.set(childId, nextDeg);
        if (nextDeg === 0) {
          nextReady.push(childId);
        }
      }
    }
    ready = [...new Set(nextReady)].sort();
  }

  if (orderedIds.length !== byId.size) {
    const remaining = [...byId.keys()].filter((id) => !orderedIds.includes(id));
    throw new DagValidationError(
      `Cycle detected in DAG involving nodes: [${remaining.join(', ')}]`,
      'DAG_CYCLE'
    );
  }

  return { orderedIds, waves };
}

/**
 * Planner Agent: builds a release/incident verification DAG tailored to bundle contents.
 * @param {object} bundle
 * @param {{ stageTimeoutMs?: number, includeAllStages?: boolean }} [options]
 */
export function planVerificationDag(bundle, options = {}) {
  const defaultTimeout = options.stageTimeoutMs ?? 1200;
  const includeAll = Boolean(options.includeAllStages);
  const hasContracts = includeAll || Boolean(bundle?.baselineSpec || bundle?.candidateSpec);
  const hasSecurity = includeAll || Boolean(bundle?.baselineManifest || bundle?.candidateManifest);
  const hasSlo = includeAll || Boolean(bundle?.sloProfile || bundle?.topology);

  /** @type {Array<object>} */
  const nodes = [
    {
      id: 'planner',
      title: 'Planner & Bundle Normalizer',
      agent: 'PlannerAgent',
      toolName: 'planner.build_dag',
      dependencies: [],
      timeoutMs: defaultTimeout,
    },
  ];

  /** @type {string[]} */
  const specialistIds = [];

  if (hasContracts) {
    nodes.push({
      id: 'contract_diff',
      title: 'Contract & OpenAPI Diff Agent',
      agent: 'ContractDiffAgent',
      toolName: 'schema.ast_parse_and_diff',
      dependencies: ['planner'],
      timeoutMs: defaultTimeout,
    });
    specialistIds.push('contract_diff');
  }

  if (hasSecurity) {
    nodes.push({
      id: 'security_audit',
      title: 'Security & Policy Guardrail Agent',
      agent: 'SecurityPolicyAgent',
      toolName: 'policy.manifest_scan',
      dependencies: ['planner'],
      timeoutMs: defaultTimeout,
    });
    specialistIds.push('security_audit');
  }

  if (hasSlo) {
    nodes.push({
      id: 'slo_blast_radius',
      title: 'SLO & Blast-Radius Analyzer',
      agent: 'SloBlastAgent',
      toolName: 'telemetry.slo_blast_probe',
      dependencies: ['planner'],
      timeoutMs: defaultTimeout,
    });
    specialistIds.push('slo_blast_radius');
  }

  nodes.push({
    id: 'resilience_probe',
    title: 'Chaos & Resilience Canary Probe',
    agent: 'ResilienceProbeAgent',
    toolName: 'resilience.canary_smoke_probe',
    dependencies: specialistIds.length > 0 ? [...specialistIds] : ['planner'],
    timeoutMs: defaultTimeout,
  });

  nodes.push({
    id: 'gatekeeper',
    title: 'Synthesis & Gatekeeper Agent',
    agent: 'GatekeeperAgent',
    toolName: 'gatekeeper.policy_evaluate',
    dependencies: ['resilience_probe'],
    timeoutMs: defaultTimeout,
  });

  const { orderedIds, waves } = computeTopologicalWaves(nodes);
  return { nodes, orderedIds, waves };
}

/**
 * Executes an async worker pool over items with bounded concurrency.
 * @template T, R
 * @param {T[]} items
 * @param {number} concurrency
 * @param {(item: T) => Promise<R>} worker
 * @returns {Promise<{ results: R[], maxActiveObserved: number }>}
 */
export async function runBoundedPool(items, concurrency, worker) {
  const limit = Math.max(1, Math.floor(concurrency || 1));
  let nextIdx = 0;
  let active = 0;
  let maxActiveObserved = 0;
  /** @type {R[]} */
  const results = new Array(items.length);

  async function nextTask() {
    while (nextIdx < items.length) {
      const idx = nextIdx;
      nextIdx += 1;
      active += 1;
      if (active > maxActiveObserved) {
        maxActiveObserved = active;
      }
      try {
        results[idx] = await worker(items[idx]);
      } finally {
        active -= 1;
      }
    }
  }

  const workerCount = Math.min(limit, items.length);
  await Promise.all(Array.from({ length: workerCount }, () => nextTask()));
  return { results, maxActiveObserved };
}

/**
 * Normalizes execution options cleanly for deterministic serialization.
 */
function normalizeOptions(options = {}) {
  return {
    seed: Number.isFinite(options.seed) ? Number(options.seed) : 42,
    maxConcurrency: Math.max(1, Number(options.maxConcurrency || 3)),
    checkpointMode: options.checkpointMode || 'auto',
    clockMode: options.clockMode || 'deterministic',
    baseTimestampMs: Number(options.baseTimestampMs || 1700000000000),
    stageTimeoutMs: Number(options.stageTimeoutMs || 1200),
    includeAllStages: Boolean(options.includeAllStages),
    policy: { ...DEFAULT_RELEASE_POLICY, ...(options.policy || {}) },
    retry: {
      maxRetries: options.retry?.maxRetries ?? 2,
      baseDelayMs: options.retry?.baseDelayMs ?? 30,
      maxDelayMs: options.retry?.maxDelayMs ?? 400,
      jitterRatio: options.retry?.jitterRatio ?? 0.25,
    },
    circuitBreaker: {
      failureThreshold: options.circuitBreaker?.failureThreshold ?? 3,
      cooldownMs: options.circuitBreaker?.cooldownMs ?? 2000,
      halfOpenSuccessThreshold: options.circuitBreaker?.halfOpenSuccessThreshold ?? 1,
    },
    rateLimiter: {
      capacity: options.rateLimiter?.capacity ?? 12,
      refillRatePerSec: options.rateLimiter?.refillRatePerSec ?? 30,
      mode: options.rateLimiter?.mode || 'wait',
      maxWaitMs: options.rateLimiter?.maxWaitMs ?? 1500,
    },
    faults: structuredClone(options.faults || {}),
  };
}

/**
 * Executes the full Multi-Agent Release & Incident Verification Mesh over a bundle.
 * @param {object} bundle
 * @param {object} [rawOptions]
 */
export async function verifyBundle(bundle, rawOptions = {}) {
  const opts = normalizeOptions(rawOptions);
  const bundleHash = await sha256Hex(bundle || {});
  const policyHash = await sha256Hex(opts.policy);
  const runId = rawOptions.runId || `run-${(await sha256Hex({ bundleHash, policyHash, seed: opts.seed })).slice(0, 12)}`;

  const clock =
    rawOptions.clock ||
    (opts.clockMode === 'real' ? createRealClock() : createDeterministicClock(opts.baseTimestampMs));

  const traceLedger = await TraceLedger.create({
    runId,
    bundleHash,
    policyHash,
    seed: opts.seed,
  });
  const memoryLedger = await MemoryLedger.create();

  // Logical tick counter for deterministic trace timestamps when desired
  let logicalSeq = 0;
  const nextTs = () => (opts.clockMode === 'deterministic' ? clock.now() : opts.baseTimestampMs + (logicalSeq += 25));

  const resilience = new ResilienceMesh({
    seed: opts.seed,
    clock,
    retry: opts.retry,
    circuitBreaker: opts.circuitBreaker,
    rateLimiter: opts.rateLimiter,
    defaultLatencyBudgetMs: opts.stageTimeoutMs,
    faults: opts.faults,
  });

  const plan = planVerificationDag(bundle, {
    stageTimeoutMs: opts.stageTimeoutMs,
    includeAllStages: opts.includeAllStages,
  });

  /** @type {Record<string, object>} */
  const nodeStates = {};
  for (const node of plan.nodes) {
    nodeStates[node.id] = {
      ...node,
      status: 'PENDING',
      startedAtMs: null,
      finishedAtMs: null,
      durationMs: 0,
      attempts: 0,
      error: null,
    };
  }

  if (typeof rawOptions.onNodeUpdate === 'function') {
    await rawOptions.onNodeUpdate({ type: 'PLAN_READY', plan, nodeStates: structuredClone(nodeStates) });
  }

  let maxObservedWaveConcurrency = 1;
  const specialistResults = {
    contractDiff: null,
    securityAudit: null,
    sloBlast: null,
    resilienceProbe: null,
    gatekeeper: null,
  };

  /**
   * Executes a single DAG node cleanly via ResilienceMesh and returns commit payload.
   */
  async function executeNode(nodeId) {
    const node = nodeStates[nodeId];
    const startedAtMs = clock.now();
    node.status = 'RUNNING';
    node.startedAtMs = startedAtMs;

    if (typeof rawOptions.onNodeUpdate === 'function') {
      await rawOptions.onNodeUpdate({ type: 'NODE_START', nodeId, nodeStates: structuredClone(nodeStates) });
    }

    try {
      let namespace = nodeId;
      let invocationResult;

      if (nodeId === 'planner') {
        invocationResult = await resilience.invoke({
          nodeId,
          toolName: node.toolName,
          input: { bundleHash, serviceName: bundle?.serviceName, candidateVersion: bundle?.candidateVersion },
          outputSchema: PLANNER_OUTPUT_SCHEMA,
          overrides: { latencyBudgetMs: node.timeoutMs },
          handler: async () => ({
            bundleHash,
            serviceName: bundle?.serviceName || 'unknown-service',
            candidateVersion: bundle?.candidateVersion || 'candidate',
            nodeCount: plan.nodes.length,
            waveCount: plan.waves.length,
            nodes: plan.nodes,
            waves: plan.waves,
          }),
        });
        namespace = 'plan';
      } else if (nodeId === 'contract_diff') {
        invocationResult = await resilience.invoke({
          nodeId,
          toolName: node.toolName,
          input: { baselineSpec: bundle?.baselineSpec, candidateSpec: bundle?.candidateSpec },
          outputSchema: CONTRACT_DIFF_OUTPUT_SCHEMA,
          overrides: { latencyBudgetMs: node.timeoutMs },
          handler: async (inp) => runContractDiffAgent(inp),
        });
        specialistResults.contractDiff = invocationResult.output;
        namespace = 'contracts';
      } else if (nodeId === 'security_audit') {
        invocationResult = await resilience.invoke({
          nodeId,
          toolName: node.toolName,
          input: { baselineManifest: bundle?.baselineManifest, candidateManifest: bundle?.candidateManifest },
          outputSchema: SECURITY_AUDIT_OUTPUT_SCHEMA,
          overrides: { latencyBudgetMs: node.timeoutMs },
          handler: async (inp) => runSecurityAuditAgent(inp),
        });
        specialistResults.securityAudit = invocationResult.output;
        namespace = 'security';
      } else if (nodeId === 'slo_blast_radius') {
        invocationResult = await resilience.invoke({
          nodeId,
          toolName: node.toolName,
          input: {
            serviceName: bundle?.serviceName,
            sloProfile: bundle?.sloProfile,
            topology: bundle?.topology,
          },
          outputSchema: SLO_BLAST_OUTPUT_SCHEMA,
          overrides: { latencyBudgetMs: node.timeoutMs },
          handler: async (inp) => runSloBlastAgent(inp),
        });
        specialistResults.sloBlast = invocationResult.output;
        namespace = 'slo';
      } else if (nodeId === 'resilience_probe') {
        invocationResult = await resilience.invoke({
          nodeId,
          toolName: node.toolName,
          input: {
            serviceName: bundle?.serviceName,
            sloProfile: bundle?.sloProfile,
            contractSummary: specialistResults.contractDiff,
            securitySummary: specialistResults.securityAudit,
          },
          outputSchema: RESILIENCE_PROBE_OUTPUT_SCHEMA,
          overrides: { latencyBudgetMs: node.timeoutMs },
          handler: async (inp) => runResilienceProbeAgent(inp),
        });
        specialistResults.resilienceProbe = invocationResult.output;
        namespace = 'resilience_probe';
      } else if (nodeId === 'gatekeeper') {
        const failedStages = Object.values(nodeStates)
          .filter((n) => n.id !== 'gatekeeper' && n.status === 'FAILED')
          .map((n) => ({
            nodeId: n.id,
            toolName: n.toolName,
            errorCode: n.error?.code || 'NODE_ERROR',
          }));
        invocationResult = await resilience.invoke({
          nodeId,
          toolName: node.toolName,
          input: {
            contractDiff: specialistResults.contractDiff,
            securityAudit: specialistResults.securityAudit,
            sloBlast: specialistResults.sloBlast,
            resilienceProbe: specialistResults.resilienceProbe,
            resilienceSnapshot: resilience.snapshot(),
            failedStages,
            policy: opts.policy,
            checkpointMode: opts.checkpointMode,
          },
          outputSchema: GATEKEEPER_OUTPUT_SCHEMA,
          overrides: { latencyBudgetMs: node.timeoutMs },
          handler: async (inp) => runGatekeeperAgent(inp),
        });
        specialistResults.gatekeeper = invocationResult.output;
        namespace = 'gatekeeper';
      } else {
        throw new Error(`Unknown DAG node "${nodeId}"`);
      }

      const finishedAtMs = clock.now();
      node.status = 'COMPLETED';
      node.finishedAtMs = finishedAtMs;
      node.durationMs = finishedAtMs - startedAtMs;
      node.attempts = invocationResult.telemetry.attemptCount;

      return {
        nodeId,
        namespace,
        ok: true,
        output: invocationResult.output,
        telemetry: invocationResult.telemetry,
      };
    } catch (err) {
      const finishedAtMs = clock.now();
      const telemetry = err?.telemetry || {
        nodeId,
        toolName: node.toolName,
        ok: false,
        errorCode: err?.code || 'NODE_ERROR',
        errorMessage: err?.message || String(err),
        attemptCount: 1,
      };
      node.status = 'FAILED';
      node.finishedAtMs = finishedAtMs;
      node.durationMs = finishedAtMs - startedAtMs;
      node.attempts = telemetry.attemptCount || 1;
      node.error = {
        code: telemetry.errorCode,
        message: telemetry.errorMessage,
      };

      if (rawOptions.failFast) {
        throw err;
      }

      return {
        nodeId,
        namespace: nodeId,
        ok: false,
        output: {
          failed: true,
          errorCode: telemetry.errorCode,
          errorMessage: telemetry.errorMessage,
        },
        telemetry,
      };
    }
  }

  for (const wave of plan.waves) {
    const sortedWave = [...wave].sort();
    const { results, maxActiveObserved } = await runBoundedPool(sortedWave, opts.maxConcurrency, executeNode);
    if (maxActiveObserved > maxObservedWaveConcurrency) {
      maxObservedWaveConcurrency = maxActiveObserved;
    }

    // Commit in canonical sorted nodeId order for strict hash determinism across parallel waves
    results.sort((a, b) => a.nodeId.localeCompare(b.nodeId));
    for (const res of results) {
      const ts = nextTs();
      await memoryLedger.commit({
        authorNode: res.nodeId,
        namespace: res.namespace,
        value: res.output,
        ts,
      });
      await traceLedger.append({
        nodeId: res.nodeId,
        kind: res.ok ? 'STAGE_COMPLETED' : 'STAGE_FAILED',
        payload: {
          ok: res.ok,
          output: res.output,
          telemetry: res.telemetry,
        },
        ts,
      });
    }

    if (typeof rawOptions.onNodeUpdate === 'function') {
      await rawOptions.onNodeUpdate({ type: 'WAVE_DONE', wave: sortedWave, nodeStates: structuredClone(nodeStates) });
    }
  }

  const gatekeeper = specialistResults.gatekeeper || {
    verdict: 'BLOCK',
    compositeRiskScore: 100,
    requiresHumanCheckpoint: opts.checkpointMode !== 'never',
    checkpointReason: 'Gatekeeper specialist failed to complete; defaulting to BLOCK.',
    blockingReasons: ['Gatekeeper stage failed'],
    holdReasons: [],
    summary: 'Gatekeeper stage failed; fail-closed BLOCK applied.',
  };

  const resilienceSnapshot = resilience.snapshot();
  const baseReport = {
    runId,
    bundleMeta: {
      serviceName: bundle?.serviceName || 'unknown-service',
      candidateVersion: bundle?.candidateVersion || 'candidate',
      bundleHash,
      policyHash,
    },
    dag: {
      waves: plan.waves,
      maxConcurrencyConfigured: opts.maxConcurrency,
      maxConcurrencyObserved: maxObservedWaveConcurrency,
      nodes: Object.values(nodeStates),
    },
    specialists: {
      contractDiff: specialistResults.contractDiff,
      securityAudit: specialistResults.securityAudit,
      sloBlast: specialistResults.sloBlast,
      resilienceProbe: specialistResults.resilienceProbe,
    },
    gatekeeper,
    resilience: resilienceSnapshot,
    memory: memoryLedger.serialize(),
    deterministicClock: opts.clockMode === 'deterministic',
  };

  // Handle Human Checkpoint Pause
  if (gatekeeper.requiresHumanCheckpoint) {
    if (rawOptions.autoDecision) {
      return await finalizeWithHumanDecision({
        baseReport,
        memoryLedger,
        traceLedger,
        ts: nextTs(),
        decision: rawOptions.autoDecision,
        reviewer: rawOptions.reviewer || 'cli-auto-reviewer',
        comment: rawOptions.comment || 'Automated checkpoint decision',
      });
    }

    const pauseTs = nextTs();
    const checkpointId = `chk-${(await sha256Hex({ runId, headHash: traceLedger.headHash })).slice(0, 10)}`;
    await traceLedger.append({
      nodeId: 'gatekeeper',
      kind: 'CHECKPOINT_PAUSED',
      payload: {
        checkpointId,
        proposedVerdict: gatekeeper.verdict,
        reason: gatekeeper.checkpointReason,
        memoryStateHash: memoryLedger.stateHash,
      },
      ts: pauseTs,
    });

    const traceJson = traceLedger.toJSON();
    const checkpoint = {
      version: '1.0',
      checkpointId,
      runId,
      proposedVerdict: gatekeeper.verdict,
      reason: gatekeeper.checkpointReason,
      allowedDecisions: ['APPROVE_RELEASE', 'OVERRIDE_HOLD', 'CONFIRM_BLOCK', 'REQUEST_ROLLBACK'],
      bundle,
      options: opts,
      dag: baseReport.dag,
      specialists: baseReport.specialists,
      gatekeeper,
      resilience: resilienceSnapshot,
      memorySnapshot: memoryLedger.serialize(),
      trace: traceJson,
    };

    return {
      status: 'PAUSED_CHECKPOINT',
      runId,
      finalVerdict: gatekeeper.verdict,
      checkpoint,
      report: {
        ...baseReport,
        finalVerdict: gatekeeper.verdict,
        humanDecision: null,
        trace: traceJson,
      },
    };
  }

  // No checkpoint required: finalize immediately
  const sealTs = nextTs();
  await traceLedger.append({
    nodeId: 'gatekeeper',
    kind: 'VERIFICATION_COMPLETED',
    payload: {
      finalVerdict: gatekeeper.verdict,
      compositeRiskScore: gatekeeper.compositeRiskScore,
      memoryStateHash: memoryLedger.stateHash,
    },
    ts: sealTs,
  });

  const traceJson = traceLedger.toJSON();
  return {
    status: 'COMPLETED',
    runId,
    finalVerdict: gatekeeper.verdict,
    checkpoint: null,
    report: {
      ...baseReport,
      finalVerdict: gatekeeper.verdict,
      humanDecision: null,
      trace: traceJson,
    },
  };
}

async function finalizeWithHumanDecision({ baseReport, memoryLedger, traceLedger, ts, decision, reviewer, comment }) {
  const finalVerdict = resolveFinalOutcome(baseReport.gatekeeper.verdict, decision);
  const humanRecord = {
    decision,
    reviewer,
    comment,
    proposedVerdict: baseReport.gatekeeper.verdict,
    finalVerdict,
  };

  await memoryLedger.commit({
    authorNode: 'human_checkpoint',
    namespace: 'human',
    value: humanRecord,
    ts,
  });

  await traceLedger.append({
    nodeId: 'human_checkpoint',
    kind: 'CHECKPOINT_RESUMED',
    payload: humanRecord,
    ts,
  });

  await traceLedger.append({
    nodeId: 'gatekeeper',
    kind: 'VERIFICATION_COMPLETED',
    payload: {
      finalVerdict,
      compositeRiskScore: baseReport.gatekeeper.compositeRiskScore,
      memoryStateHash: memoryLedger.stateHash,
    },
    ts: ts + 10,
  });

  const traceJson = traceLedger.toJSON();
  return {
    status: 'COMPLETED',
    runId: baseReport.runId,
    finalVerdict,
    checkpoint: null,
    report: {
      ...baseReport,
      finalVerdict,
      humanDecision: humanRecord,
      memory: memoryLedger.serialize(),
      trace: traceJson,
    },
  };
}

/**
 * Resumes a serialized Human Checkpoint, validating the trace chain before finalizing.
 * @param {object} checkpoint
 * @param {{ decision: string, reviewer?: string, comment?: string }} resolution
 */
export async function resumeCheckpoint(checkpoint, resolution) {
  if (!checkpoint || !checkpoint.trace || !checkpoint.memorySnapshot) {
    throw new Error('Invalid checkpoint payload: missing trace or memorySnapshot');
  }

  const chainCheck = await verifyTraceChain(checkpoint.trace);
  if (!chainCheck.valid) {
    throw new Error(`Checkpoint trace integrity check failed: ${chainCheck.reason}`);
  }

  const memoryLedger = MemoryLedger.fromSnapshot(checkpoint.memorySnapshot);
  const traceLedger = TraceLedger.fromJSON(checkpoint.trace);

  const lastTs = traceLedger.events.length > 0 ? traceLedger.events[traceLedger.events.length - 1].ts : 1700000000000;
  const nextTs = lastTs + 25;

  const baseReport = {
    runId: checkpoint.runId,
    bundleMeta: {
      serviceName: checkpoint.bundle?.serviceName || 'unknown-service',
      candidateVersion: checkpoint.bundle?.candidateVersion || 'candidate',
      bundleHash: checkpoint.trace.bundleHash,
      policyHash: checkpoint.trace.policyHash,
    },
    dag: checkpoint.dag,
    specialists: checkpoint.specialists,
    gatekeeper: checkpoint.gatekeeper,
    resilience: checkpoint.resilience,
    memory: checkpoint.memorySnapshot,
    deterministicClock: checkpoint.options?.clockMode === 'deterministic',
  };

  return finalizeWithHumanDecision({
    baseReport,
    memoryLedger,
    traceLedger,
    ts: nextTs,
    decision: resolution.decision,
    reviewer: resolution.reviewer || 'sre-lead',
    comment: resolution.comment || '',
  });
}

/**
 * Verifies a trace ledger cryptographically and optionally recomputes deterministic execution
 * against the source bundle to prove byte-exact hash parity.
 * @param {{ trace: object, bundle?: object, options?: object, recompute?: boolean }} params
 */
export async function replayVerification({ trace, bundle, options = {}, recompute = false }) {
  const chainVerification = await verifyTraceChain(trace);
  if (!chainVerification.valid) {
    return {
      ok: false,
      chainValid: false,
      parityMatch: false,
      chainVerification,
      reason: chainVerification.reason,
    };
  }

  if (!recompute || !bundle) {
    return {
      ok: true,
      chainValid: true,
      parityMatch: null,
      chainVerification,
      recomputedHeadHash: null,
      recordedHeadHash: chainVerification.headHash,
    };
  }

  const pauseEvent = (trace.events || []).find((e) => e.kind === 'CHECKPOINT_PAUSED');
  const humanEvent = (trace.events || []).find((e) => e.kind === 'CHECKPOINT_RESUMED');
  const rerunOpts = {
    ...options,
    runId: trace.runId,
    seed: trace.seed,
    clockMode: 'deterministic',
  };

  let rerun;
  if (pauseEvent && humanEvent?.payload?.decision) {
    const pausedRun = await verifyBundle(bundle, rerunOpts);
    if (pausedRun.status !== 'PAUSED_CHECKPOINT' || !pausedRun.checkpoint) {
      return {
        ok: false,
        chainValid: true,
        parityMatch: false,
        chainVerification,
        recordedHeadHash: chainVerification.headHash,
        recomputedHeadHash: pausedRun.report.trace.headHash,
        reason: 'Recomputed run did not pause at checkpoint as recorded in trace.',
      };
    }
    rerun = await resumeCheckpoint(pausedRun.checkpoint, {
      decision: humanEvent.payload.decision,
      reviewer: humanEvent.payload.reviewer,
      comment: humanEvent.payload.comment,
    });
  } else {
    if (humanEvent?.payload?.decision) {
      rerunOpts.autoDecision = humanEvent.payload.decision;
      rerunOpts.reviewer = humanEvent.payload.reviewer;
      rerunOpts.comment = humanEvent.payload.comment;
    }
    rerun = await verifyBundle(bundle, rerunOpts);
  }
  const recomputedHeadHash = rerun.report.trace.headHash;
  const parityMatch = recomputedHeadHash === chainVerification.headHash;

  return {
    ok: parityMatch,
    chainValid: true,
    parityMatch,
    chainVerification,
    recordedHeadHash: chainVerification.headHash,
    recomputedHeadHash,
    reason: parityMatch ? 'Deterministic replay headHash matched byte-for-byte.' : 'Recomputed headHash differed from recorded trace.',
  };
}
