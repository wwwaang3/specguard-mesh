import {
  verifyBundle,
  resumeCheckpoint,
  replayVerification,
  verifyTraceChain,
  synthesizeExecutiveBrief,
  ResilienceMesh,
  createDeterministicClock,
} from './vendor/engine/index.mjs';
import { getFixture, listFixtures } from './vendor/fixtures/index.mjs';

const state = {
  fixtureId: 'payment-gateway-v2',
  bundle: getFixture('payment-gateway-v2'),
  editorTab: 'specs',
  findingsFilter: 'all',
  lastResult: null,
  ephemeralApiKey: '',
  breakerLabMesh: null,
  breakerLabClock: null,
};

const el = (id) => document.getElementById(id);

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function shortHash(hash) {
  if (!hash) return '—';
  return `${hash.slice(0, 10)}…${hash.slice(-6)}`;
}

function severityPill(sev) {
  const s = String(sev || '').toUpperCase();
  if (s === 'CRITICAL' || s === 'BLOCK' || s === 'BLOCKED' || s === 'OPEN' || s === 'FAILED') {
    return `<span class="pill pill-danger">${escapeHtml(s)}</span>`;
  }
  if (s === 'HIGH' || s === 'MEDIUM' || s === 'CONDITIONAL_HOLD' || s === 'PAUSED_CHECKPOINT' || s === 'HALF_OPEN' || s === 'OVERRIDE_HOLD') {
    return `<span class="pill pill-warn">${escapeHtml(s)}</span>`;
  }
  if (s === 'PASS' || s === 'COMPLETED' || s === 'CLOSED' || s === 'INFO' || s === 'APPROVED_WITH_OVERRIDE') {
    return `<span class="pill pill-ok">${escapeHtml(s)}</span>`;
  }
  return `<span class="pill pill-neutral">${escapeHtml(s)}</span>`;
}

function getEditorPayload(bundle, tab) {
  if (tab === 'specs') {
    return {
      baselineSpec: bundle.baselineSpec || {},
      candidateSpec: bundle.candidateSpec || {},
    };
  }
  if (tab === 'manifests') {
    return {
      baselineManifest: bundle.baselineManifest || {},
      candidateManifest: bundle.candidateManifest || {},
    };
  }
  return {
    serviceName: bundle.serviceName,
    candidateVersion: bundle.candidateVersion,
    sloProfile: bundle.sloProfile || {},
    topology: bundle.topology || {},
  };
}

function refreshEditor() {
  const payload = getEditorPayload(state.bundle, state.editorTab);
  el('jsonEditor').value = JSON.stringify(payload, null, 2);
  el('jsonStatus').textContent = 'Valid JSON';
  el('jsonStatus').style.color = '#4ade80';
}

function applyEditorChanges() {
  try {
    const parsed = JSON.parse(el('jsonEditor').value);
    if (state.editorTab === 'specs') {
      state.bundle.baselineSpec = parsed.baselineSpec;
      state.bundle.candidateSpec = parsed.candidateSpec;
    } else if (state.editorTab === 'manifests') {
      state.bundle.baselineManifest = parsed.baselineManifest;
      state.bundle.candidateManifest = parsed.candidateManifest;
    } else {
      state.bundle.serviceName = parsed.serviceName || state.bundle.serviceName;
      state.bundle.candidateVersion = parsed.candidateVersion || state.bundle.candidateVersion;
      state.bundle.sloProfile = parsed.sloProfile;
      state.bundle.topology = parsed.topology;
    }
    el('jsonStatus').textContent = 'Applied JSON to active bundle';
    el('jsonStatus').style.color = '#4ade80';
    return true;
  } catch (err) {
    el('jsonStatus').textContent = `JSON Parse Error: ${err.message}`;
    el('jsonStatus').style.color = '#f87171';
    return false;
  }
}

function collectFaultRules() {
  const tool = el('faultToolSelect').value;
  const transientFailures = Number(el('faultTransientInput').value || 0);
  const latencySpikeMs = Number(el('faultSpikeInput').value || 0);
  const malformedOutput = el('faultMalformedCheck').checked;
  const rateLimitBurst = el('faultRateBurstCheck').checked;
  const hardOutage = el('faultHardOutageCheck').checked;

  if (!transientFailures && !latencySpikeMs && !malformedOutput && !rateLimitBurst && !hardOutage) {
    return {};
  }
  return {
    [tool]: {
      transientFailures,
      latencySpikeMs,
      malformedOutput,
      rateLimitBurst,
      hardOutage,
    },
  };
}

function applyChaosPreset(preset) {
  el('faultTransientInput').value = '0';
  el('faultSpikeInput').value = '0';
  el('faultMalformedCheck').checked = false;
  el('faultRateBurstCheck').checked = false;
  el('faultHardOutageCheck').checked = false;
  el('budgetInput').value = '1200';

  if (preset === 'transient503') {
    el('faultToolSelect').value = 'schema.ast_parse_and_diff';
    el('faultTransientInput').value = '2';
  } else if (preset === 'rateBurst') {
    el('faultToolSelect').value = 'telemetry.slo_blast_probe';
    el('faultRateBurstCheck').checked = true;
  } else if (preset === 'timeoutMalformed') {
    el('faultToolSelect').value = 'telemetry.slo_blast_probe';
    el('budgetInput').value = '80';
    el('faultSpikeInput').value = '240';
    el('faultMalformedCheck').checked = true;
  } else if (preset === 'hardOutage') {
    el('faultToolSelect').value = 'policy.manifest_scan';
    el('faultHardOutageCheck').checked = true;
  }
}

function renderDagSvg(dag) {
  const waves = dag?.waves || [];
  const nodesById = new Map((dag?.nodes || []).map((n) => [n.id, n]));
  const width = 760;
  const height = 220;
  const colWidth = width / Math.max(1, waves.length);

  const coords = new Map();
  waves.forEach((wave, wIdx) => {
    const x = colWidth * wIdx + colWidth / 2;
    const stepY = height / (wave.length + 1);
    wave.forEach((id, rIdx) => {
      coords.set(id, { x, y: stepY * (rIdx + 1) });
    });
  });

  const edges = [];
  for (const node of dag?.nodes || []) {
    const to = coords.get(node.id);
    if (!to) continue;
    for (const dep of node.dependencies || []) {
      const from = coords.get(dep);
      if (!from) continue;
      edges.push(
        `<line x1="${from.x + 64}" y1="${from.y}" x2="${to.x - 64}" y2="${to.y}" stroke="#3b5272" stroke-width="2" marker-end="url(#arrow)" />`
      );
    }
  }

  const boxes = [];
  for (const [id, pos] of coords.entries()) {
    const node = nodesById.get(id);
    const status = node?.status || 'PENDING';
    const fill =
      status === 'COMPLETED' ? '#0f291e' : status === 'FAILED' ? '#2c1215' : '#162030';
    const stroke =
      status === 'COMPLETED' ? '#22c55e' : status === 'FAILED' ? '#ef4444' : '#38bdf8';
    boxes.push(`
      <g transform="translate(${pos.x - 64}, ${pos.y - 24})">
        <rect width="128" height="48" rx="8" fill="${fill}" stroke="${stroke}" stroke-width="1.6" />
        <text x="64" y="20" text-anchor="middle" fill="#e6edf7" font-size="11" font-family="ui-monospace, monospace" font-weight="700">${escapeHtml(id)}</text>
        <text x="64" y="36" text-anchor="middle" fill="#93a4bd" font-size="10" font-family="ui-monospace, monospace">${escapeHtml(status)} · ${node?.attempts || 0}x</text>
      </g>
    `);
  }

  el('dagGraphWrap').innerHTML = `
    <svg viewBox="0 0 ${width} ${height}" width="100%" height="210" role="img" aria-label="Verification DAG Graph">
      <defs>
        <marker id="arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="#38bdf8" />
        </marker>
      </defs>
      ${edges.join('')}
      ${boxes.join('')}
    </svg>
  `;
}

function renderWaterfall(dag) {
  const nodes = dag?.nodes || [];
  const maxDur = Math.max(10, ...nodes.map((n) => n.durationMs || 0));
  el('stageWaterfall').innerHTML = nodes
    .map((n) => {
      const pct = Math.max(6, Math.round(((n.durationMs || 0) / maxDur) * 100));
      const cls = n.status === 'FAILED' ? 'failed' : 'ok';
      return `
        <div class="waterfall-row">
          <span class="mono-inline" style="color:#e6edf7">${escapeHtml(n.id)}</span>
          ${severityPill(n.status)}
          <div class="bar-track"><div class="bar-fill ${cls}" style="width:${pct}%"></div></div>
          <span class="mono-inline">${n.durationMs}ms · ${n.attempts}x</span>
        </div>
      `;
    })
    .join('');
}

function renderResilience(resilience) {
  const cbs = Object.values(resilience?.circuitBreakers || {});
  const rls = resilience?.rateLimiters || {};
  el('resilienceSeedMeta').textContent = `Seed: ${resilience?.seed ?? 42}`;

  el('resilienceMatrix').innerHTML = cbs
    .map((cb) => {
      const bucket = rls[cb.toolName] || {};
      const transText = (cb.transitions || []).map((t) => `${t.from}→${t.to}`).join(', ') || 'None';
      return `
        <div class="res-card">
          <div class="res-card-head">
            <span class="mono-inline" style="color:#e6edf7;font-weight:700">${escapeHtml(cb.toolName)}</span>
            ${severityPill(cb.state)}
          </div>
          <div class="res-stats">
            <span>ok=${cb.totalSuccesses}</span>
            <span>fail=${cb.totalFailures}</span>
            <span>shortCircuits=${cb.shortCircuits}</span>
            <span>tokens=${bucket.tokensRemaining ?? '—'}/${bucket.capacity ?? '—'}</span>
            <span>throttled=${bucket.throttled ?? 0}</span>
          </div>
          <div class="mono-inline" style="margin-top:4px">Transitions: ${escapeHtml(transText)}</div>
        </div>
      `;
    })
    .join('');
}

function renderCheckpointAndMemory(result) {
  const { status, checkpoint, report } = result;
  const badge = el('checkpointBadge');
  const buttons = el('checkpointButtons').querySelectorAll('button');
  const reasonsEl = el('policyReasonsList');

  if (status === 'PAUSED_CHECKPOINT' && checkpoint) {
    badge.className = 'pill pill-warn';
    badge.textContent = `PAUSED [${checkpoint.checkpointId}]`;
    el('checkpointReason').textContent = checkpoint.reason;
    buttons.forEach((b) => {
      b.disabled = false;
    });
  } else {
    badge.className = report.humanDecision ? 'pill pill-ok' : 'pill pill-neutral';
    badge.textContent = report.humanDecision
      ? `RESUMED: ${report.humanDecision.decision}`
      : 'No Checkpoint Needed';
    el('checkpointReason').textContent = report.humanDecision
      ? `Signed off by ${report.humanDecision.reviewer} (${report.humanDecision.decision} -> ${report.finalVerdict}).`
      : report.gatekeeper.checkpointReason;
    buttons.forEach((b) => {
      b.disabled = true;
    });
  }

  const reasons = [
    ...(report.gatekeeper.blockingReasons || []).map((r) => ({ kind: 'block', text: r })),
    ...(report.gatekeeper.holdReasons || []).map((r) => ({ kind: 'hold', text: r })),
  ];
  reasonsEl.innerHTML =
    reasons.length > 0
      ? reasons
          .map((r) => `<div class="reason-item ${r.kind === 'block' ? 'block' : ''}">${escapeHtml(r.text)}</div>`)
          .join('')
      : '<div class="muted">Zero blocking or hold reasons recorded.</div>';

  const commits = report.memory?.commits || [];
  el('memoryDiffList').innerHTML = commits
    .map((c) => {
      const ch = c.changes?.[0] || {};
      return `
        <div class="diff-entry">
          <div><strong>v${c.version}</strong> [${escapeHtml(c.authorNode)}] ${escapeHtml(ch.op)} <code>${escapeHtml(ch.path)}</code></div>
          <div class="muted">stateHash: ${shortHash(c.stateHashBefore)} → ${shortHash(c.stateHashAfter)}</div>
        </div>
      `;
    })
    .join('');
}

function renderFindings(report) {
  const filter = state.findingsFilter;
  const items = [];

  if (filter === 'all' || filter === 'contract') {
    for (const f of report.specialists?.contractDiff?.findings || []) {
      items.push({
        domain: 'CONTRACT',
        severity: f.severity,
        title: `${f.category} (${f.breaking ? 'BREAKING' : 'ADDITIVE'})`,
        pointer: f.jsonPointer,
        desc: f.description,
        rem: f.remediation,
      });
    }
  }
  if (filter === 'all' || filter === 'security') {
    for (const f of report.specialists?.securityAudit?.findings || []) {
      items.push({
        domain: f.regression ? 'SEC-REGRESSION' : 'SECURITY',
        severity: f.severity,
        title: `${f.ruleId}${f.evidence ? ` · ${f.evidence}` : ''}`,
        pointer: f.jsonPointer,
        desc: f.description,
        rem: f.remediation,
      });
    }
  }
  if (filter === 'all' || filter === 'slo') {
    for (const f of report.specialists?.sloBlast?.findings || []) {
      items.push({
        domain: 'SLO',
        severity: f.severity,
        title: f.category,
        pointer: '/sloProfile',
        desc: f.description,
        rem: f.remediation,
      });
    }
  }

  el('findingsList').innerHTML =
    items.length > 0
      ? items
          .map(
            (item) => `
          <div class="finding-card">
            <div class="finding-head">
              <strong>${escapeHtml(item.domain)}: ${escapeHtml(item.title)}</strong>
              ${severityPill(item.severity)}
            </div>
            <div>${escapeHtml(item.desc)}</div>
            <div class="finding-meta">Pointer: ${escapeHtml(item.pointer)} | Fix: ${escapeHtml(item.rem)}</div>
          </div>
        `
          )
          .join('')
      : '<div class="muted">No findings in the selected category.</div>';
}

function renderTrace(report) {
  const events = report.trace?.events || [];
  el('traceTableBody').innerHTML = events
    .map(
      (evt) => `
      <tr>
        <td>#${evt.seq}</td>
        <td>${escapeHtml(evt.nodeId)}</td>
        <td>${escapeHtml(evt.kind)}</td>
        <td>${shortHash(evt.prevHash)}</td>
        <td>${shortHash(evt.eventHash)}</td>
      </tr>
    `
    )
    .join('');
}

async function refreshBrief() {
  if (!state.lastResult?.report) return;
  const provider = el('byokProviderSelect').value;
  state.ephemeralApiKey = el('byokKeyInput').value;
  const badge = el('briefModeBadge');

  try {
    const brief = await synthesizeExecutiveBrief({
      report: state.lastResult.report,
      provider,
      apiKey: state.ephemeralApiKey,
    });
    badge.textContent = brief.mode === 'byok-llm' ? brief.provider : 'Offline Deterministic';
    badge.className = brief.mode === 'byok-llm' ? 'pill pill-ok' : 'pill pill-neutral';
    el('executiveBriefOutput').textContent = brief.text;
  } catch (err) {
    badge.textContent = 'BYOK Error';
    badge.className = 'pill pill-danger';
    el('executiveBriefOutput').textContent = `BYOK synthesis error: ${err.message}\n\nFalling back to local deterministic summary...`;
  }
}

async function renderResult(result) {
  state.lastResult = result;
  const { report, status, finalVerdict } = result;

  el('kpiVerdict').innerHTML = severityPill(finalVerdict);
  el('kpiStatus').textContent = `Run ${report.runId} · ${status}`;
  el('kpiRisk').textContent = `${report.gatekeeper.compositeRiskScore}/100`;
  el('kpiService').textContent = `${report.bundleMeta.serviceName} (${report.bundleMeta.candidateVersion})`;

  const brk = report.specialists?.contractDiff?.breakingCount ?? 0;
  const secCrit = report.specialists?.securityAudit?.criticalCount ?? 0;
  const secHigh = report.specialists?.securityAudit?.highCount ?? 0;
  el('kpiFindings').textContent = `${brk} Break · ${secCrit} Crit / ${secHigh} High`;

  const slo = report.specialists?.sloBlast;
  el('kpiSlo').textContent = slo
    ? `Blast ${slo.blastRadiusScore}/100 · p99 headroom ${slo.latencyHeadroomMs}ms`
    : 'SLO: not configured';

  el('kpiHash').textContent = shortHash(report.trace.headHash);
  el('kpiEvents').textContent = `Events: ${report.trace.eventCount}`;
  el('dagConcurrencyMeta').textContent = `Waves: ${report.dag.waves.length} · Max Parallel: ${report.dag.maxConcurrencyObserved}/${report.dag.maxConcurrencyConfigured}`;

  const chainCheck = await verifyTraceChain(report.trace);
  const pb = el('parityBadge');
  pb.className = chainCheck.valid ? 'pill pill-ok' : 'pill pill-danger';
  pb.textContent = chainCheck.valid ? `Chain Valid (${chainCheck.eventCount})` : 'Chain Invalid';

  el('replayStatusBanner').className = 'status-banner';
  el('replayStatusBanner').textContent = `Genesis ${shortHash(report.trace.genesisHash)} → Head ${shortHash(report.trace.headHash)} (${report.trace.eventCount} chained SHA-256 events)`;

  renderDagSvg(report.dag);
  renderWaterfall(report.dag);
  renderResilience(report.resilience);
  renderCheckpointAndMemory(result);
  renderFindings(report);
  renderTrace(report);
  await refreshBrief();
}

async function executeRun() {
  const opts = {
    seed: Number(el('seedInput').value || 42),
    maxConcurrency: Number(el('concurrencyInput').value || 3),
    checkpointMode: el('checkpointModeSelect').value,
    stageTimeoutMs: Number(el('budgetInput').value || 1200),
    faults: collectFaultRules(),
    clockMode: 'deterministic',
  };

  const result = await verifyBundle(state.bundle, opts);
  await renderResult(result);
}

async function runBreakerLabTrip() {
  const clock = createDeterministicClock(1700000000000);
  const mesh = new ResilienceMesh({
    seed: Number(el('seedInput').value || 42),
    clock,
    retry: { maxRetries: 0 },
    circuitBreaker: { failureThreshold: 3, cooldownMs: 2000, halfOpenSuccessThreshold: 1 },
    faults: { 'lab.target': { hardOutage: true } },
  });
  const schema = { type: 'object', required: ['ok'], properties: { ok: { type: 'boolean' } } };

  for (let i = 0; i < 3; i += 1) {
    try {
      await mesh.invoke({
        nodeId: 'lab',
        toolName: 'lab.target',
        input: {},
        outputSchema: schema,
        handler: async () => ({ ok: true }),
      });
    } catch {
      // expected failure
    }
  }
  let shortCircuited = false;
  try {
    await mesh.invoke({
      nodeId: 'lab',
      toolName: 'lab.target',
      input: {},
      outputSchema: schema,
      handler: async () => ({ ok: true }),
    });
  } catch (err) {
    shortCircuited = err.code === 'CIRCUIT_OPEN';
  }
  state.breakerLabMesh = mesh;
  state.breakerLabClock = clock;
  const snap = mesh.getCircuitBreaker('lab.target').snapshot();
  el('breakerLabStatus').textContent = `State=${snap.state}, shortCircuits=${snap.shortCircuits} (fast-failed=${shortCircuited})`;
}

async function runBreakerLabProbe() {
  if (!state.breakerLabMesh || !state.breakerLabClock) {
    await runBreakerLabTrip();
  }
  state.breakerLabClock.advance(2100);
  state.breakerLabMesh.faultInjector.clearRule('lab.target');
  await state.breakerLabMesh.invoke({
    nodeId: 'lab',
    toolName: 'lab.target',
    input: {},
    outputSchema: { type: 'object', required: ['ok'], properties: { ok: { type: 'boolean' } } },
    handler: async () => ({ ok: true }),
  });
  const snap = state.breakerLabMesh.getCircuitBreaker('lab.target').snapshot();
  el('breakerLabStatus').textContent = `Recovered! State=${snap.state} · Transitions: ${snap.transitions.map((t) => `${t.from}→${t.to}`).join(', ')}`;
}

function init() {
  const fixtures = listFixtures();
  const select = el('fixtureSelect');
  select.innerHTML = fixtures
    .map((f) => `<option value="${escapeHtml(f.id)}">${escapeHtml(f.title)}</option>`)
    .join('');
  select.value = state.fixtureId;

  refreshEditor();

  select.addEventListener('change', async () => {
    state.fixtureId = select.value;
    state.bundle = getFixture(state.fixtureId);
    refreshEditor();
    await executeRun();
  });

  el('resetBtn').addEventListener('click', async () => {
    state.bundle = getFixture(state.fixtureId);
    applyChaosPreset('clean');
    refreshEditor();
    await executeRun();
  });

  el('runBtn').addEventListener('click', async () => {
    await executeRun();
  });

  document.querySelectorAll('[data-chaos-preset]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      applyChaosPreset(btn.dataset.chaosPreset);
      await executeRun();
    });
  });

  document.querySelectorAll('[data-editor-tab]').forEach((tab) => {
    tab.addEventListener('click', () => {
      document.querySelectorAll('[data-editor-tab]').forEach((t) => t.classList.remove('active'));
      tab.classList.add('active');
      state.editorTab = tab.dataset.editorTab;
      refreshEditor();
    });
  });

  el('applyJsonBtn').addEventListener('click', async () => {
    if (applyEditorChanges()) {
      await executeRun();
    }
  });

  el('checkpointButtons').querySelectorAll('button').forEach((btn) => {
    btn.addEventListener('click', async () => {
      if (!state.lastResult?.checkpoint) return;
      const resumed = await resumeCheckpoint(state.lastResult.checkpoint, {
        decision: btn.dataset.decision,
        reviewer: el('reviewerInput').value || 'sre-lead',
        comment: el('commentInput').value || '',
      });
      await renderResult(resumed);
    });
  });

  document.querySelectorAll('[data-finding-filter]').forEach((tab) => {
    tab.addEventListener('click', () => {
      document.querySelectorAll('[data-finding-filter]').forEach((t) => t.classList.remove('active'));
      tab.classList.add('active');
      state.findingsFilter = tab.dataset.findingFilter;
      if (state.lastResult?.report) renderFindings(state.lastResult.report);
    });
  });

  el('verifyChainBtn').addEventListener('click', async () => {
    if (!state.lastResult?.report?.trace) return;
    const res = await verifyTraceChain(state.lastResult.report.trace);
    el('replayStatusBanner').className = res.valid ? 'status-banner ok' : 'status-banner err';
    el('replayStatusBanner').textContent = res.valid
      ? `Chain Cryptographically Verified: ${res.eventCount} events, headHash=${res.headHash}`
      : `Chain Invalid at seq ${res.failedAtSeq}: ${res.reason}`;
  });

  el('replayParityBtn').addEventListener('click', async () => {
    if (!state.lastResult?.report?.trace) return;
    const replay = await replayVerification({
      trace: state.lastResult.report.trace,
      bundle: state.bundle,
      recompute: true,
      options: {
        checkpointMode: el('checkpointModeSelect').value,
        maxConcurrency: Number(el('concurrencyInput').value || 3),
        stageTimeoutMs: Number(el('budgetInput').value || 1200),
        faults: collectFaultRules(),
      },
    });
    el('replayStatusBanner').className = replay.ok ? 'status-banner ok' : 'status-banner err';
    el('replayStatusBanner').textContent = replay.ok
      ? `Deterministic Replay Parity CONFIRMED! Recorded=${shortHash(replay.recordedHeadHash)} == Recomputed=${shortHash(replay.recomputedHeadHash)}`
      : `Replay Mismatch: ${replay.reason}`;
  });

  el('downloadTraceBtn').addEventListener('click', () => {
    if (!state.lastResult?.report?.trace) return;
    const blob = new Blob([JSON.stringify(state.lastResult.report.trace, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `specguard-trace-${state.lastResult.report.runId}.json`;
    a.click();
    URL.revokeObjectURL(url);
  });

  el('uploadTraceInput').addEventListener('change', async (ev) => {
    const file = ev.target.files?.[0];
    if (!file) return;
    try {
      const imported = JSON.parse(await file.text());
      const res = await verifyTraceChain(imported);
      el('replayStatusBanner').className = res.valid ? 'status-banner ok' : 'status-banner err';
      el('replayStatusBanner').textContent = res.valid
        ? `Imported Trace Verified (${file.name}): ${res.eventCount} events, headHash=${res.headHash}`
        : `Imported Trace TAMPERED (${file.name}) at seq ${res.failedAtSeq}: ${res.reason}`;
    } catch (err) {
      el('replayStatusBanner').className = 'status-banner err';
      el('replayStatusBanner').textContent = `Failed to parse imported trace: ${err.message}`;
    }
    ev.target.value = '';
  });

  el('synthesizeBriefBtn').addEventListener('click', refreshBrief);
  el('clearByokBtn').addEventListener('click', async () => {
    el('byokKeyInput').value = '';
    el('byokProviderSelect').value = 'none';
    state.ephemeralApiKey = '';
    await refreshBrief();
  });

  el('breakerTripBtn').addEventListener('click', runBreakerLabTrip);
  el('breakerProbeBtn').addEventListener('click', runBreakerLabProbe);

  executeRun();
}

init();
