/**
 * Synthesis & Human-Checkpoint Gatekeeper Agent.
 * Aggregates specialist findings, applies deterministic release policy gates,
 * computes composite risk score, and determines whether human approval is required.
 */

export const GATEKEEPER_OUTPUT_SCHEMA = {
  type: 'object',
  required: [
    'verdict',
    'compositeRiskScore',
    'requiresHumanCheckpoint',
    'checkpointReason',
    'blockingReasons',
    'holdReasons',
    'summary',
  ],
  additionalProperties: false,
  properties: {
    verdict: { type: 'string', enum: ['PASS', 'CONDITIONAL_HOLD', 'BLOCK'] },
    compositeRiskScore: { type: 'number', minimum: 0, maximum: 100 },
    requiresHumanCheckpoint: { type: 'boolean' },
    checkpointReason: { type: 'string' },
    blockingReasons: { type: 'array', items: { type: 'string' } },
    holdReasons: { type: 'array', items: { type: 'string' } },
    summary: { type: 'string', minLength: 1 },
  },
};

export const DEFAULT_RELEASE_POLICY = {
  maxBreakingChanges: 0,
  maxCriticalSecurity: 0,
  maxHighSecurity: 0,
  maxCompositeRiskForPass: 29,
  maxCompositeRiskForHold: 64,
  requireCanaryForHighBlastRadius: true,
  allowOpenCircuit: false,
};

/**
 * Evaluates specialist results and tool resilience telemetry against policy.
 * @param {{
 *   contractDiff?: object,
 *   securityAudit?: object,
 *   sloBlast?: object,
 *   resilienceProbe?: object,
 *   resilienceSnapshot?: object,
 *   policy?: Partial<typeof DEFAULT_RELEASE_POLICY>,
 *   checkpointMode?: 'auto' | 'always' | 'never'
 * }} input
 */
export function runGatekeeperAgent(input) {
  const policy = { ...DEFAULT_RELEASE_POLICY, ...(input?.policy || {}) };
  const checkpointMode = input?.checkpointMode || 'auto';

  const contract = input?.contractDiff || { breakingCount: 0, warningCount: 0, riskScore: 0, findings: [] };
  const security = input?.securityAudit || { criticalCount: 0, highCount: 0, mediumCount: 0, regressionCount: 0, riskScore: 0, findings: [] };
  const slo = input?.sloBlast || { blastRadiusScore: 0, budgetBreached: false, canaryReady: true, riskScore: 0, findings: [] };
  const probe = input?.resilienceProbe || { probePassed: true, fallbackConfigured: true };
  const resilience = input?.resilienceSnapshot || { circuitBreakers: {} };
  const failedStages = Array.isArray(input?.failedStages) ? input.failedStages : [];

  const openCircuits = Object.values(resilience.circuitBreakers || {})
    .filter((cb) => cb.state === 'OPEN')
    .map((cb) => cb.toolName);

  const blockingReasons = [];
  const holdReasons = [];

  if (failedStages.length > 0) {
    blockingReasons.push(
      `Fail-closed: specialist stage(s) failed [${failedStages.map((s) => `${s.nodeId}:${s.errorCode}`).join(', ')}]`
    );
  }
  if (security.criticalCount > policy.maxCriticalSecurity) {
    blockingReasons.push(`${security.criticalCount} CRITICAL security policy violation(s) detected`);
  }
  if (contract.breakingCount > policy.maxBreakingChanges) {
    blockingReasons.push(`${contract.breakingCount} breaking OpenAPI/schema change(s) exceed policy limit (${policy.maxBreakingChanges})`);
  }
  if (!policy.allowOpenCircuit && openCircuits.length > 0) {
    blockingReasons.push(`Specialist tool circuit breaker(s) OPEN: [${openCircuits.join(', ')}]`);
  }
  if (probe.probePassed === false) {
    blockingReasons.push('Canary health & resilience probe failed');
  }

  if (security.highCount > policy.maxHighSecurity) {
    holdReasons.push(`${security.highCount} HIGH severity security finding(s) require review`);
  }
  if (slo.budgetBreached) {
    holdReasons.push('Projected p99 latency exceeds SLO latency budget');
  }
  if (policy.requireCanaryForHighBlastRadius && slo.blastRadiusScore >= 40 && !slo.canaryReady) {
    holdReasons.push(`High blast radius (${slo.blastRadiusScore}/100) without configured canary auto-rollback`);
  }
  if ((contract.warningCount || 0) > 0) {
    holdReasons.push(`${contract.warningCount} non-breaking contract compatibility warning(s)`);
  }
  if ((security.mediumCount || 0) > 0) {
    holdReasons.push(`${security.mediumCount} MEDIUM severity policy finding(s)`);
  }

  const compositeRiskScore = Math.min(
    100,
    Math.round(
      contract.riskScore * 0.35 +
      security.riskScore * 0.4 +
      slo.riskScore * 0.25 +
      (openCircuits.length > 0 ? 25 : 0) +
      (failedStages.length > 0 ? 45 : 0) +
      (probe.probePassed === false ? 20 : 0)
    )
  );

  /** @type {'PASS' | 'CONDITIONAL_HOLD' | 'BLOCK'} */
  let verdict = 'PASS';
  if (blockingReasons.length > 0 || compositeRiskScore > policy.maxCompositeRiskForHold) {
    verdict = 'BLOCK';
  } else if (holdReasons.length > 0 || compositeRiskScore > policy.maxCompositeRiskForPass) {
    verdict = 'CONDITIONAL_HOLD';
  }

  let requiresHumanCheckpoint = false;
  let checkpointReason = 'All automated gates passed within policy thresholds.';
  if (checkpointMode === 'always') {
    requiresHumanCheckpoint = true;
    checkpointReason = `Checkpoint policy is "always" (proposed verdict: ${verdict}, risk ${compositeRiskScore}/100).`;
  } else if (checkpointMode === 'auto' && (verdict === 'CONDITIONAL_HOLD' || verdict === 'BLOCK')) {
    requiresHumanCheckpoint = true;
    checkpointReason =
      verdict === 'BLOCK'
        ? `Release blocked by policy gates (${blockingReasons[0] || `composite risk ${compositeRiskScore}/100`}); awaiting human confirmation or rollback.`
        : `Release placed on conditional hold (${holdReasons[0] || `composite risk ${compositeRiskScore}/100`}); awaiting human sign-off.`;
  }

  const summary = `Gatekeeper verdict: ${verdict} (composite risk ${compositeRiskScore}/100, blocking=${blockingReasons.length}, hold=${holdReasons.length}).`;

  return {
    verdict,
    compositeRiskScore,
    requiresHumanCheckpoint,
    checkpointReason,
    blockingReasons,
    holdReasons,
    summary,
  };
}

export const ALLOWED_HUMAN_DECISIONS = [
  'APPROVE_RELEASE',
  'OVERRIDE_HOLD',
  'CONFIRM_BLOCK',
  'REQUEST_ROLLBACK',
];

/**
 * Resolves final release status from Gatekeeper verdict and Human Checkpoint decision.
 * @param {'PASS' | 'CONDITIONAL_HOLD' | 'BLOCK'} proposedVerdict
 * @param {string} decision
 * @returns {'PASS' | 'APPROVED_WITH_OVERRIDE' | 'BLOCKED' | 'ROLLBACK_TRIGGERED'}
 */
export function resolveFinalOutcome(proposedVerdict, decision) {
  if (!ALLOWED_HUMAN_DECISIONS.includes(decision)) {
    throw new Error(`Invalid human checkpoint decision "${decision}". Allowed: ${ALLOWED_HUMAN_DECISIONS.join(', ')}`);
  }
  if (decision === 'CONFIRM_BLOCK') return 'BLOCKED';
  if (decision === 'REQUEST_ROLLBACK') return 'ROLLBACK_TRIGGERED';
  if (decision === 'OVERRIDE_HOLD') return 'APPROVED_WITH_OVERRIDE';
  // APPROVE_RELEASE
  return proposedVerdict === 'PASS' ? 'PASS' : 'APPROVED_WITH_OVERRIDE';
}
