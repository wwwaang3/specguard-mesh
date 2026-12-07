# SpecGuard Mesh

**Deterministic Multi-Agent Release & Incident Verification Mesh**

[![Pure ESM Runtime](https://img.shields.io/badge/runtime-Pure%20ESM%20(Zero%20Deps)-0284c7.svg)](#architecture)
[![Tests](https://img.shields.io/badge/node%20--test-25%20passing-22c55e.svg)](#verification--cli-benchmarks)
[![Live Console](https://img.shields.io/badge/live%20console-GitHub%20Pages-38bdf8.svg)](https://wwwaang3.github.io/specguard-mesh/)

**Live Interactive Web Console:** [https://wwwaang3.github.io/specguard-mesh/](https://wwwaang3.github.io/specguard-mesh/)  
**Public Repository:** [https://github.com/wwwaang3/specguard-mesh](https://github.com/wwwaang3/specguard-mesh)

---

## Why SpecGuard Mesh

Modern release pipelines and incident hotfixes fail at the boundaries between teams: an OpenAPI request schema quietly adds a required field, an IAM/Kubernetes manifest introduces wildcard privileges or exposes unauthenticated routes, or an emergency patch raises p99 latency beyond downstream SLO budgets—while naive LLM wrappers hallucinate checks or collapse on transient tool failures.

**SpecGuard Mesh** is a zero-dependency, deterministic multi-agent verification runtime written in pure ES Modules that runs **identically in Node.js (`v24.18.0`) and modern browsers**:

- **Dynamic DAG Planner & Bounded-Concurrency Scheduler** (`packages/engine/dag-scheduler.mjs`)
- **4 Deterministic Specialist Agents** (`packages/engine/agents/`):
  1. **Contract & OpenAPI Diff Agent** (`contract-diff.mjs`): AST diffing across OpenAPI 3.x & JSON Schemas with local `$ref` resolution, JSON-Pointer tracking, request/response directionality, enum/constraint narrowing, and auth-scheme downgrade detection.
  2. **Security & Policy Guardrail Agent** (`security-policy.mjs`): Scans deployment/RBAC/API-gateway manifests for wildcard IAM/RBAC, privileged containers, synthetic credential patterns (with redaction), missing auth, CORS wildcards, disabled TLS/rate-limits, and unsafe egress (`0.0.0.0/0` and IMDS metadata IPs), tracking regressions against baseline.
  3. **SLO, Blast-Radius & Resilience Probe Agent** (`slo-analyzer.mjs`): BFS transitive dependent graph blast-radius scoring, single-point-of-failure checks, p99 latency headroom against SLO budgets, canary rollback readiness, and synthetic probe verification.
  4. **Synthesis & Human-Checkpoint Gatekeeper Agent** (`gatekeeper.mjs`): Fail-closed policy evaluation (`PASS` / `CONDITIONAL_HOLD` / `BLOCK`), pause/serialize/resume Human Checkpoints, and optional BYOK (`OpenAI` / `Anthropic` / `Gemini`) executive brief synthesis while working 100% locally offline with zero API keys by default.
- **Chaos & Resilience Guardrail Runtime** (`packages/engine/resilience.mjs`): Wraps every specialist tool call with:
  - **Retry + Capped Exponential Backoff + Deterministic Seeded Jitter** (Mulberry32 PRNG)
  - **Per-Tool Circuit Breaker State Machine** (`CLOSED -> OPEN -> HALF_OPEN -> CLOSED`)
  - **Token-Bucket Rate Limiter** (`wait` and `reject` modes with burst telemetry)
  - **Per-Stage Latency Budget & `AbortController` Timeout Enforcement**
  - **Strict JSON Output Schema Validator** (`packages/engine/schema-validator.mjs`)
- **Immutable Diffed Memory Ledger & SHA-256 Hash-Chained Execution Trace** (`memory-ledger.mjs`, `crypto.mjs`): Records every agent write, checkpoint decision, and tool telemetry event into a Web Crypto SHA-256 hash chain so both Node CLI and browser replay verify **byte-exact `headHash` parity**.

---

## Architecture

```mermaid
flowchart TD
  B["Release / Incident Bundle"] --> P["Planner Agent (DAG Construction)"]
  P --> W1["Wave 1: Bounded Parallel Pool"]
  W1 --> C["Contract & OpenAPI Diff Agent"]
  W1 --> S["Security & Policy Guardrail Agent"]
  W1 --> L["SLO & Blast-Radius Analyzer"]
  C --> R["Chaos & Resilience Middleware"]
  S --> R
  L --> R
  R --> RP["Canary & Resilience Probe"]
  RP --> G["Synthesis & Gatekeeper Agent"]
  G -->|"PASS"| SEAL["SHA-256 Trace Seal"]
  G -->|"CONDITIONAL_HOLD / BLOCK"| CHK["Human Checkpoint (Serialize & Pause)"]
  CHK -->|"Approve / Override / Block / Rollback"| SEAL
  SEAL --> REP["Deterministic Replay Verifier & Brief"]
```

### Repository Structure

- `packages/engine/` — Pure ESM runtime (`index.mjs`, `crypto.mjs`, `schema-validator.mjs`, `resilience.mjs`, `memory-ledger.mjs`, `dag-scheduler.mjs`, `byok-synthesizer.mjs`, `agents/*`).
- `fixtures/` — Scenario bundles (`payment-gateway-v2.json`, `canary-checkout-v1_4.json`, `incident-blast-triage.json`, plus synchronized `catalog.mjs` / `index.mjs`).
- `cli/specguard.mjs` — CLI supporting `verify`, `resume`, `replay`, and `chaos-bench`.
- `scripts/sync-docs.mjs` — Sync & `--check` parity verifier copying `packages/engine` + `fixtures` into `docs/vendor/` for zero-drift GitHub Pages execution.
- `test/` — Automated test suites (`25` tests via `/usr/local/bin/node --test`).
- `docs/` — Interactive GitHub Pages web console (`index.html`, `styles.css`, `app.mjs`, `vendor/`).

---

## Interactive Web Console

Open **[https://wwwaang3.github.io/specguard-mesh/](https://wwwaang3.github.io/specguard-mesh/)** to:
- Switch or live-edit OpenAPI specs, IAM/deployment manifests, and SLO topologies.
- Inject transient HTTP 503s, latency spikes, token-bucket bursts, malformed JSON outputs, or hard outages, and step through `CLOSED -> OPEN -> HALF_OPEN -> CLOSED` in the Circuit Breaker Probe Lab.
- Inspect the SVG DAG graph, stage waterfall, shared Memory Ledger diffs, Human Checkpoint approvals, and cryptographic SHA-256 trace verification & deterministic replay parity.

![SpecGuard Mesh Desktop Console](./assets/desktop-console.png)

---

## Verification & CLI Benchmarks

Run the full automated test suite and zero-drift check with Node (`v24.18.0`):

```bash
/usr/local/bin/node --test test/*.test.mjs
/usr/local/bin/node scripts/sync-docs.mjs --check
```

Run CLI verification, checkpoint pause/resume, deterministic replay, and chaos benchmarks:

```bash
# Verify breaking release bundle (pauses at Human Checkpoint)
/usr/local/bin/node cli/specguard.mjs verify --fixture payment-gateway-v2 --out-checkpoint chk.json

# Resume serialized checkpoint and emit deterministic SHA-256 trace
/usr/local/bin/node cli/specguard.mjs resume --checkpoint chk.json --decision CONFIRM_BLOCK --reviewer sre-lead --out-trace trace.json

# Cryptographically verify trace & recompute deterministic headHash parity
/usr/local/bin/node cli/specguard.mjs replay --trace trace.json --fixture payment-gateway-v2 --recompute

# Run 7-scenario deterministic chaos & resilience benchmark suite
/usr/local/bin/node cli/specguard.mjs chaos-bench
```

### Observed Benchmark & Test Output

- **Automated Test Suite (`/usr/local/bin/node --test test/*.test.mjs`)**: `25/25` passing (`0` failed, `0` skipped) across 4 test suites.
- **Sync Parity (`/usr/local/bin/node scripts/sync-docs.mjs --check`)**: `11` engine files and `5` fixture files verified in exact byte-for-byte parity between `packages/engine` / `fixtures` and `docs/vendor/`.
- **`cli/specguard.mjs chaos-bench` (seed `42`, `32.87ms` total wall time across 7 scenarios)**:
  - `baseline-canary-pass`: `PASS` (`COMPLETED`, headHash `d43d6fa1573881e0...`)
  - `payment-v2-checkpoint-block`: `BLOCK -> BLOCKED` (`PAUSED_CHECKPOINT -> COMPLETED`, headHash `18fe8ebf72941c5c...`)
  - `transient-503-backoff-recovery`: `PASS` after `3` attempts (`COMPLETED`)
  - `circuit-breaker-lifecycle`: `CLOSED -> OPEN -> HALF_OPEN -> CLOSED` (`shortCircuited: true`)
  - `token-bucket-burst-throttling`: `allowed: 5`, `throttled: 3`, `totalWaitMs: 300`
  - `timeout-and-schema-guard-fail-closed`: `BLOCK` (`ABORT_TIMEOUT` + `SCHEMA_VALIDATION_ERROR`)
  - `deterministic-trace-parity`: `5` iterations, `allHashesIdentical: true` (`70a7a86506f9c390...`)

---

## Third-Party Components & Disclosure

Per **Zyrelyx Global AI Hackathon** disclosure rules:

1. **Runtime Dependencies**: **Zero external npm runtime packages (`0` dependencies in `package.json`)**. The entire engine, CLI, test suite, and browser console run exclusively on standard ECMAScript modules and platform built-ins:
   - **Node.js `v24.18.0` built-in standard modules** (`node:test`, `node:assert/strict`, `node:fs`, `node:path`, `node:os`, `node:http`, `node:child_process`, `node:perf_hooks`, `node:url`) used only in CLI, sync scripts, and tests.
   - **Web Standard APIs** (`globalThis.crypto.subtle` SHA-256, `TextEncoder`, `AbortController`, `fetch`, `SVG`, HTML5/CSS3) used across the shared `packages/engine` runtime and `docs/` web UI.
2. **Optional BYOK External LLM Providers**: The optional executive brief synthesizer (`packages/engine/byok-synthesizer.mjs`) supports user-supplied ephemeral API keys for OpenAI, Anthropic, or Gemini via standard `fetch`. By default (`provider: 'none'`), SpecGuard Mesh operates **100% locally offline** with deterministic local synthesis and never stores or transmits credentials.
3. **Synthetic Fixtures**: All API specifications, manifests, and synthetic credential patterns (e.g. `sgn_test_fixture_*`) in `fixtures/` and `test/` are 100% synthetic test data created for verification and demonstration.

## License

[MIT](./LICENSE)
