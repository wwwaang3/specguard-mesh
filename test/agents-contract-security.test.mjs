import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  runContractDiffAgent,
  runSecurityAuditAgent,
  runSloBlastAgent,
} from '../packages/engine/index.mjs';
import { getFixture } from '../fixtures/index.mjs';

describe('Specialist Agents: Contract Diff, Security Guardrail, and SLO Blast Radius', () => {
  it('detects breaking OpenAPI changes including $ref required additions, removed paths, enum removals, and auth downgrades', () => {
    const pay = getFixture('payment-gateway-v2');
    const diff = runContractDiffAgent({
      baselineSpec: pay.baselineSpec,
      candidateSpec: pay.candidateSpec,
    });

    assert.equal(diff.mode, 'openapi');
    assert.ok(diff.breakingCount >= 5, `Expected >=5 breaking findings, got ${diff.breakingCount}`);

    const categories = new Set(diff.findings.map((f) => f.category));
    assert.ok(categories.has('ENDPOINT_REMOVED'));
    assert.ok(categories.has('AUTH_SCHEME_WEAKENED'));
    assert.ok(categories.has('REQUEST_REQUIRED_FIELD_ADDED'));
    assert.ok(categories.has('REQUEST_ENUM_VALUE_REMOVED'));
    assert.ok(categories.has('RESPONSE_FIELD_REMOVED'));

    const ptr = diff.findings.find((f) => f.category === 'ENDPOINT_REMOVED')?.jsonPointer;
    assert.equal(ptr, '/paths/~1v1~1charges~1{chargeId}');
  });

  it('passes clean additive OpenAPI evolution without false-positive breaking errors', () => {
    const canary = getFixture('canary-checkout-v1_4');
    const diff = runContractDiffAgent({
      baselineSpec: canary.baselineSpec,
      candidateSpec: canary.candidateSpec,
    });

    assert.equal(diff.breakingCount, 0);
    assert.ok(diff.nonBreakingCount >= 3);
    assert.equal(diff.riskScore, 0);
  });

  it('diffs standalone JSON Schemas in json-schema mode', () => {
    const diff = runContractDiffAgent({
      baselineSpec: {
        type: 'object',
        required: ['id'],
        properties: {
          id: { type: ['string', 'integer'] },
          note: { type: 'string', maxLength: 100 },
        },
      },
      candidateSpec: {
        type: 'object',
        required: ['id', 'tenantId'],
        properties: {
          id: { type: 'string' },
          tenantId: { type: 'string' },
          note: { type: 'string', maxLength: 40 },
        },
      },
    });
    assert.equal(diff.mode, 'json-schema');
    assert.equal(diff.breakingCount, 3);
  });

  it('detects RBAC wildcards, container privilege escalation, missing auth, CORS wildcards, and regressions', () => {
    const pay = getFixture('payment-gateway-v2');
    const audit = runSecurityAuditAgent({
      baselineManifest: pay.baselineManifest,
      candidateManifest: pay.candidateManifest,
    });

    assert.ok(audit.criticalCount >= 3);
    assert.ok(audit.regressionCount >= 5);
    const rules = new Set(audit.findings.map((f) => f.ruleId));
    assert.ok(rules.has('SEC-RBAC-WILDCARD'));
    assert.ok(rules.has('SEC-PRIVILEGED-CONTAINER'));
    assert.ok(rules.has('SEC-CORS-WILDCARD'));
    assert.ok(rules.has('SEC-AUTH-MISSING'));
    assert.ok(rules.has('SEC-RATE-LIMIT-DISABLED'));
    assert.ok(rules.has('SEC-SECRET-PATTERN'));
  });

  it('detects and redacts synthetic secret patterns, unsafe egress, and disabled TLS without raw leaks', () => {
    // Construct synthetic token strings dynamically in test runtime
    const syntheticAws = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
    const syntheticGh = ['ghp', '_TestFixture0000000000000000000000'].join('');
    const syntheticPem = ['-----BEGIN ', 'RSA PRIVATE KEY-----'].join('');

    const audit = runSecurityAuditAgent({
      baselineManifest: {},
      candidateManifest: {
        env: {
          AWS_KEY: syntheticAws,
          GH_TOKEN: syntheticGh,
          SIGNING_PEM: syntheticPem,
        },
        networkPolicy: {
          egress: [{ cidr: '169.254.169.254/32' }, { cidr: '0.0.0.0/0' }],
        },
        gateway: {
          tls: { enabled: false, minTlsVersion: '1.0' },
          upstream: 'http://internal-billing.prod.local/pay',
        },
      },
    });

    const secretFindings = audit.findings.filter((f) => f.ruleId === 'SEC-SECRET-PATTERN');
    assert.equal(secretFindings.length, 3);
    for (const f of secretFindings) {
      assert.ok(!f.evidence.includes(syntheticAws));
      assert.ok(!f.evidence.includes(syntheticGh));
    }
    const rules = new Set(audit.findings.map((f) => f.ruleId));
    assert.ok(rules.has('SEC-UNSAFE-EGRESS'));
    assert.ok(rules.has('SEC-TLS-DISABLED'));
  });

  it('computes transitive blast radius, unprotected SPOFs, and SLO latency headroom', () => {
    const incident = getFixture('incident-blast-triage');
    const slo = runSloBlastAgent({
      serviceName: incident.serviceName,
      sloProfile: incident.sloProfile,
      topology: incident.topology,
    });

    assert.deepEqual(slo.transitiveDependents, [
      'admin-portal',
      'checkout-api',
      'payment-gateway',
      'webhook-dispatcher',
    ]);
    assert.deepEqual(slo.singlePointsOfFailure, ['webhook-dispatcher']);
    assert.equal(slo.latencyHeadroomMs, 8);
    assert.equal(slo.budgetBreached, false);
    assert.equal(slo.canaryReady, true);
    assert.ok(slo.blastRadiusScore >= 60);
  });

  it('flags SLO latency budget breach and missing canary rollback when profile exceeds thresholds', () => {
    const pay = getFixture('payment-gateway-v2');
    const slo = runSloBlastAgent({
      serviceName: pay.serviceName,
      sloProfile: pay.sloProfile,
      topology: pay.topology,
    });
    assert.equal(slo.budgetBreached, true);
    assert.equal(slo.latencyHeadroomMs, -7);
    assert.equal(slo.canaryReady, false);
    assert.ok(slo.findings.some((f) => f.category === 'LATENCY_BUDGET_BREACH'));
    assert.ok(slo.findings.some((f) => f.category === 'CANARY_ROLLBACK_UNCONFIGURED'));
  });
});
