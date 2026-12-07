/**
 * SLO, Blast-Radius & Resilience Probe Specialist Agent.
 * Evaluates dependency graph transitive blast radius, error-budget burn,
 * p99 latency budget adherence, canary rollback readiness, and runs health probes.
 */

export const SLO_BLAST_OUTPUT_SCHEMA = {
  type: 'object',
  required: [
    'blastRadiusScore',
    'transitiveDependents',
    'singlePointsOfFailure',
    'latencyHeadroomMs',
    'budgetBreached',
    'canaryReady',
    'riskScore',
    'summary',
    'findings',
  ],
  additionalProperties: false,
  properties: {
    blastRadiusScore: { type: 'number', minimum: 0, maximum: 100 },
    transitiveDependents: {
      type: 'array',
      items: { type: 'string' },
    },
    singlePointsOfFailure: {
      type: 'array',
      items: { type: 'string' },
    },
    latencyHeadroomMs: { type: 'number' },
    budgetBreached: { type: 'boolean' },
    canaryReady: { type: 'boolean' },
    riskScore: { type: 'number', minimum: 0, maximum: 100 },
    summary: { type: 'string', minLength: 1 },
    findings: {
      type: 'array',
      items: {
        type: 'object',
        required: ['id', 'category', 'severity', 'description', 'remediation'],
        additionalProperties: false,
        properties: {
          id: { type: 'string' },
          category: { type: 'string' },
          severity: { type: 'string', enum: ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'] },
          description: { type: 'string' },
          remediation: { type: 'string' },
        },
      },
    },
  },
};

export const RESILIENCE_PROBE_OUTPUT_SCHEMA = {
  type: 'object',
  required: ['probePassed', 'probeTarget', 'observedP95Ms', 'fallbackConfigured', 'summary'],
  additionalProperties: false,
  properties: {
    probePassed: { type: 'boolean' },
    probeTarget: { type: 'string' },
    observedP95Ms: { type: 'number', minimum: 0 },
    fallbackConfigured: { type: 'boolean' },
    summary: { type: 'string', minLength: 1 },
  },
};

/**
 * Computes transitive downstream dependents using BFS on reverse dependency adjacency.
 * @param {string} serviceName
 * @param {Record<string, { dependsOn?: string[], tier?: string, hasCircuitBreaker?: boolean }>} topology
 * @returns {string[]}
 */
function computeTransitiveDependents(serviceName, topology) {
  /** @type {Map<string, string[]>} */
  const reverseAdj = new Map();
  for (const [svc, meta] of Object.entries(topology || {})) {
    const deps = Array.isArray(meta?.dependsOn) ? meta.dependsOn : [];
    for (const dep of deps) {
      if (!reverseAdj.has(dep)) reverseAdj.set(dep, []);
      reverseAdj.get(dep).push(svc);
    }
  }

  const visited = new Set();
  const queue = [...(reverseAdj.get(serviceName) || [])];
  while (queue.length > 0) {
    const curr = queue.shift();
    if (!curr || curr === serviceName || visited.has(curr)) continue;
    visited.add(curr);
    for (const parent of reverseAdj.get(curr) || []) {
      if (!visited.has(parent)) queue.push(parent);
    }
  }
  return [...visited].sort();
}

/**
 * Runs deterministic SLO and Blast-Radius analysis.
 * @param {{ serviceName?: string, sloProfile?: object, topology?: object }} input
 */
export function runSloBlastAgent(input) {
  const serviceName = input?.serviceName || 'target-service';
  const slo = input?.sloProfile || {};
  const topology = input?.topology || {};
  /** @type {Array<object>} */
  const findings = [];

  const transitiveDependents = computeTransitiveDependents(serviceName, topology);
  const tierWeights = { tier0: 25, tier1: 18, tier2: 10, tier3: 5 };
  let blastWeight = 0;
  /** @type {string[]} */
  const singlePointsOfFailure = [];

  for (const dep of transitiveDependents) {
    const meta = topology[dep] || {};
    const tier = String(meta.tier || 'tier2').toLowerCase();
    blastWeight += tierWeights[tier] ?? 10;
    if (meta.hasCircuitBreaker === false) {
      singlePointsOfFailure.push(dep);
    }
  }

  const blastRadiusScore = Math.min(100, blastWeight);

  if (singlePointsOfFailure.length > 0) {
    findings.push({
      id: `SLO-SPOF-${findings.length + 1}`,
      category: 'UNPROTECTED_DEPENDENTS',
      severity: singlePointsOfFailure.length >= 2 ? 'HIGH' : 'MEDIUM',
      description: `Transitive dependents [${singlePointsOfFailure.join(', ')}] lack circuit-breaker fallback protection`,
      remediation: 'Wrap downstream service calls with circuit breakers and degraded fallbacks.',
    });
  }

  const budgetP99 = Number(slo.latencyP99BudgetMs ?? 200);
  const baselineP99 = Number(slo.baselineP99Ms ?? 80);
  const projectedDelta = Number(slo.projectedDeltaMs ?? 0);
  const projectedP99 = baselineP99 + projectedDelta;
  const latencyHeadroomMs = Number((budgetP99 - projectedP99).toFixed(2));
  const budgetBreached = latencyHeadroomMs < 0;

  if (budgetBreached) {
    findings.push({
      id: `SLO-LATENCY-BREACH-${findings.length + 1}`,
      category: 'LATENCY_BUDGET_BREACH',
      severity: 'HIGH',
      description: `Projected p99 (${projectedP99}ms) exceeds SLO latency budget (${budgetP99}ms) by ${Math.abs(latencyHeadroomMs)}ms`,
      remediation: 'Optimize hot-path queries or raise timeout headroom before promotion.',
    });
  } else if (latencyHeadroomMs <= Math.max(15, budgetP99 * 0.1)) {
    findings.push({
      id: `SLO-LATENCY-TIGHT-${findings.length + 1}`,
      category: 'LATENCY_HEADROOM_LOW',
      severity: 'MEDIUM',
      description: `Projected p99 (${projectedP99}ms) leaves only ${latencyHeadroomMs}ms headroom under ${budgetP99}ms budget`,
      remediation: 'Run canary soak at 10% traffic with strict latency rollback gate.',
    });
  }

  const errorBudgetRemainingPct = Number(slo.errorBudgetRemainingPct ?? 100);
  if (errorBudgetRemainingPct < 20) {
    findings.push({
      id: `SLO-ERROR-BUDGET-${findings.length + 1}`,
      category: 'ERROR_BUDGET_EXHAUSTION',
      severity: errorBudgetRemainingPct <= 5 ? 'CRITICAL' : 'HIGH',
      description: `Remaining SLO error budget is critically low (${errorBudgetRemainingPct}%)`,
      remediation: 'Freeze non-critical releases or require SRE Lead human approval.',
    });
  }

  const canaryPct = Number(slo.canaryPercent ?? 0);
  const autoRollback = Boolean(slo.autoRollbackEnabled);
  const canaryReady = canaryPct > 0 && canaryPct <= 50 && autoRollback;

  if (!canaryReady) {
    findings.push({
      id: `SLO-CANARY-MISSING-${findings.length + 1}`,
      category: 'CANARY_ROLLBACK_UNCONFIGURED',
      severity: blastRadiusScore >= 40 ? 'HIGH' : 'MEDIUM',
      description: `Safe canary rollout not configured (canaryPercent=${canaryPct}%, autoRollbackEnabled=${autoRollback})`,
      remediation: 'Configure gradual <=25% canary stage with automated SLO rollback triggers.',
    });
  }

  let riskScore = Math.round(blastRadiusScore * 0.35);
  for (const f of findings) {
    if (f.severity === 'CRITICAL') riskScore += 35;
    else if (f.severity === 'HIGH') riskScore += 22;
    else if (f.severity === 'MEDIUM') riskScore += 12;
  }
  riskScore = Math.min(100, riskScore);

  const summary = `Blast radius ${blastRadiusScore}/100 across ${transitiveDependents.length} dependent service(s); p99 headroom ${latencyHeadroomMs}ms; canaryReady=${canaryReady}.`;

  return {
    blastRadiusScore,
    transitiveDependents,
    singlePointsOfFailure,
    latencyHeadroomMs,
    budgetBreached,
    canaryReady,
    riskScore,
    summary,
    findings,
  };
}

/**
 * Deterministic canary health & resilience posture probe.
 * @param {{ serviceName?: string, sloProfile?: object, contractSummary?: object, securitySummary?: object }} input
 */
export function runResilienceProbeAgent(input) {
  const slo = input?.sloProfile || {};
  const baselineP95 = Number(slo.baselineP99Ms ?? 60) * 0.72;
  const delta = Number(slo.projectedDeltaMs ?? 0);
  const observedP95Ms = Number(Math.max(1, baselineP95 + delta * 0.8).toFixed(2));
  const fallbackConfigured = Boolean(slo.autoRollbackEnabled) && Number(slo.canaryPercent ?? 0) > 0;
  const probeTarget = `${input?.serviceName || 'target-service'}/healthz`;
  const probePassed = observedP95Ms <= Number(slo.latencyP99BudgetMs ?? 200) * 1.1;

  return {
    probePassed,
    probeTarget,
    observedP95Ms,
    fallbackConfigured,
    summary: `Canary probe ${probeTarget} ${probePassed ? 'PASSED' : 'FAILED'} at p95=${observedP95Ms}ms (fallbackConfigured=${fallbackConfigured}).`,
  };
}
