/**
 * Optional BYOK (Bring-Your-Own-Key) Executive Brief Synthesizer.
 * Operates 100% offline deterministically by default with zero external API keys.
 * When the user supplies an ephemeral OpenAI/Anthropic/Gemini API key in memory,
 * formats a grounded executive release decision brief strictly from verified ledger outputs.
 */

/**
 * Builds deterministic offline executive brief strictly from verified specialist findings.
 * @param {object} report
 * @returns {{ provider: string, mode: 'deterministic-offline' | 'byok-llm', text: string }}
 */
export function buildDeterministicExecutiveBrief(report) {
  const service = report.bundleMeta?.serviceName || 'unknown-service';
  const version = report.bundleMeta?.candidateVersion || 'candidate';
  const verdict = report.finalVerdict || report.gatekeeper?.verdict || 'UNKNOWN';
  const risk = report.gatekeeper?.compositeRiskScore ?? 0;

  const contract = report.specialists?.contractDiff;
  const security = report.specialists?.securityAudit;
  const slo = report.specialists?.sloBlast;

  const lines = [
    `[SpecGuard Mesh Deterministic Brief] ${service} (${version}) -> ${verdict} (Risk ${risk}/100)`,
    `- Contract Diff: ${contract ? `${contract.breakingCount} breaking, ${contract.warningCount} warning(s), ${contract.nonBreakingCount} additive` : 'not run'}`,
    `- Security & Policy: ${security ? `${security.criticalCount} CRITICAL, ${security.highCount} HIGH, ${security.regressionCount} regression(s)` : 'not run'}`,
    `- SLO & Blast Radius: ${slo ? `score ${slo.blastRadiusScore}/100 across ${slo.transitiveDependents.length} dependent(s), p99 headroom ${slo.latencyHeadroomMs}ms` : 'not run'}`,
  ];

  const topReasons = [
    ...(report.gatekeeper?.blockingReasons || []),
    ...(report.gatekeeper?.holdReasons || []),
  ].slice(0, 4);

  if (topReasons.length > 0) {
    lines.push(`- Key Policy Signals: ${topReasons.join(' | ')}`);
  } else {
    lines.push('- Key Policy Signals: All contract, security, SLO, and resilience checks passed.');
  }

  if (report.trace?.headHash) {
    lines.push(`- Trace Ledger Head (SHA-256): ${report.trace.headHash.slice(0, 16)}... (${report.trace.eventCount} events)`);
  }

  return {
    provider: 'local-deterministic',
    mode: 'deterministic-offline',
    text: lines.join('\n'),
  };
}

/**
 * Generates an executive summary, optionally calling OpenAI, Anthropic, or Gemini via user-supplied key.
 * Keys are used strictly for the single fetch call and never persisted.
 * @param {{
 *   report: object,
 *   provider?: 'none' | 'openai' | 'anthropic' | 'gemini',
 *   apiKey?: string,
 *   model?: string,
 *   fetchImpl?: typeof fetch
 * }} params
 */
export async function synthesizeExecutiveBrief({ report, provider = 'none', apiKey = '', model, fetchImpl = globalThis.fetch }) {
  const trimmedKey = String(apiKey || '').trim();
  if (!provider || provider === 'none' || !trimmedKey) {
    return buildDeterministicExecutiveBrief(report);
  }

  if (typeof fetchImpl !== 'function') {
    throw new Error('fetch API unavailable for BYOK LLM synthesis');
  }

  const groundedContext = JSON.stringify({
    service: report.bundleMeta?.serviceName,
    candidateVersion: report.bundleMeta?.candidateVersion,
    verdict: report.finalVerdict || report.gatekeeper?.verdict,
    compositeRiskScore: report.gatekeeper?.compositeRiskScore,
    blockingReasons: report.gatekeeper?.blockingReasons,
    holdReasons: report.gatekeeper?.holdReasons,
    contractSummary: report.specialists?.contractDiff?.summary,
    securitySummary: report.specialists?.securityAudit?.summary,
    sloSummary: report.specialists?.sloBlast?.summary,
    traceHeadHash: report.trace?.headHash,
  });

  const systemPrompt =
    'You are a Principal SRE Release Gatekeeper. Summarize ONLY the verified findings in the JSON payload below into a crisp 4-bullet executive action brief. Do not invent facts or omit critical blockers.';

  if (provider === 'openai') {
    const chosenModel = model || 'gpt-4o-mini';
    const res = await fetchImpl('https://api.openai.com/v1/chat/completions', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${trimmedKey}`,
      },
      body: JSON.stringify({
        model: chosenModel,
        temperature: 0.1,
        messages: [
          { role: 'system', content: systemPrompt },
          { role: 'user', content: groundedContext },
        ],
      }),
    });
    if (!res.ok) {
      throw new Error(`OpenAI BYOK request failed with HTTP ${res.status}`);
    }
    const data = await res.json();
    const text = data?.choices?.[0]?.message?.content?.trim();
    if (!text) throw new Error('OpenAI BYOK response contained empty content');
    return { provider: `openai:${chosenModel}`, mode: 'byok-llm', text };
  }

  if (provider === 'anthropic') {
    const chosenModel = model || 'claude-3-5-haiku-latest';
    const res = await fetchImpl('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-api-key': trimmedKey,
        'anthropic-version': '2023-06-01',
      },
      body: JSON.stringify({
        model: chosenModel,
        max_tokens: 350,
        temperature: 0.1,
        system: systemPrompt,
        messages: [{ role: 'user', content: groundedContext }],
      }),
    });
    if (!res.ok) {
      throw new Error(`Anthropic BYOK request failed with HTTP ${res.status}`);
    }
    const data = await res.json();
    const text = data?.content?.[0]?.text?.trim();
    if (!text) throw new Error('Anthropic BYOK response contained empty content');
    return { provider: `anthropic:${chosenModel}`, mode: 'byok-llm', text };
  }

  if (provider === 'gemini') {
    const chosenModel = model || 'gemini-2.0-flash';
    const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(chosenModel)}:generateContent?key=${encodeURIComponent(trimmedKey)}`;
    const res = await fetchImpl(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        contents: [{ parts: [{ text: `${systemPrompt}\n\n${groundedContext}` }] }],
        generationConfig: { temperature: 0.1, maxOutputTokens: 350 },
      }),
    });
    if (!res.ok) {
      throw new Error(`Gemini BYOK request failed with HTTP ${res.status}`);
    }
    const data = await res.json();
    const text = data?.candidates?.[0]?.content?.parts?.[0]?.text?.trim();
    if (!text) throw new Error('Gemini BYOK response contained empty content');
    return { provider: `gemini:${chosenModel}`, mode: 'byok-llm', text };
  }

  throw new Error(`Unsupported BYOK provider "${provider}"`);
}
