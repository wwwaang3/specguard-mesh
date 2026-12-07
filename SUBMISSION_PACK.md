# SpecGuard Mesh — Zyrelyx Global AI Hackathon Submission Pack

Copy-paste ready fields for **Zyrelyx Global AI Hackathon** ([https://zyrelyx-global-ai-hackathon.devpost.com/](https://zyrelyx-global-ai-hackathon.devpost.com/)).

---

## Devpost Submission Fields

### Project Name
`SpecGuard Mesh`

### Elevator Pitch (Tagline)
`Deterministic multi-agent DAG verification mesh for API contracts, security guardrails, SLO blast radius, chaos-resilient tool middleware, and SHA-256 trace replay.`

### Built With (Tags)
`javascript`, `nodejs`, `es-modules`, `openapi`, `multi-agent-systems`, `circuit-breaker`, `web-crypto`, `github-pages`

### Public Source Code Repository URL
`https://github.com/wwwaang3/specguard-mesh`

### Live Demo URL
`https://wwwaang3.github.io/specguard-mesh/`

### About the Project (Copy-Paste Markdown)

#### Inspiration
Release incidents rarely happen because of a single syntax error—they happen when multiple silent regressions align across teams: a breaking OpenAPI request field slips into a schema, an IAM/Kubernetes manifest quietly widens RBAC permissions or drops route auth, and a hotfix pushes p99 latency past downstream SLO error budgets. Worse, thin LLM agent wrappers fail silently under transient 503s, accept malformed JSON payloads, and produce non-reproducible audit trails.

**SpecGuard Mesh** solves this with a zero-dependency, deterministic multi-agent orchestration engine written in pure ES Modules that executes **identically in Node.js (`v24.18.0`) and directly in modern browsers**.

#### What It Does
Given a release or incident bundle (baseline vs. candidate OpenAPI/JSON schemas, deployment/IAM/gateway manifests, and SLO traffic/dependency topology), SpecGuard Mesh:
1. **Plans & Schedules a Verification DAG (`DagScheduler`)**: Topologically sorts specialist tasks into waves with cycle/missing-dependency validation, bounded parallel concurrency, and a shared versioned `MemoryLedger` tracking structural diffs and SHA-256 state hashes.
2. **Runs 4 Deterministic Specialist Agents**:
   - **Contract & OpenAPI Diff Agent**: Resolves local `$ref` pointers and performs AST diffing across OpenAPI 3.x and JSON Schemas to flag path/method removals, newly required fields, type narrowing, enum removals, response compatibility breaks, and auth-scheme downgrades with exact JSON Pointers.
   - **Security & Policy Guardrail Agent**: Scans deployment, container, RBAC/IAM, CORS, TLS, rate-limit, egress, and env manifests for privilege escalations, wildcard permissions, missing route auth, unsafe metadata egress, and synthetic credential patterns (redacted in findings), distinguishing newly introduced regressions from baseline.
   - **SLO & Blast-Radius Analyzer + Canary Probe**: Traverses transitive service dependency graphs via BFS, detects unprotected single points of failure, computes p99 latency budget headroom, and checks canary auto-rollback readiness.
   - **Synthesis & Human-Checkpoint Gatekeeper**: Enforces fail-closed release policy (`PASS` / `CONDITIONAL_HOLD` / `BLOCK`), pauses at serializable **Human Checkpoints** for operator review (`APPROVE_RELEASE`, `OVERRIDE_HOLD`, `CONFIRM_BLOCK`, `REQUEST_ROLLBACK`), and generates either an offline deterministic brief or an optional ephemeral **BYOK** (`OpenAI` / `Anthropic` / `Gemini`) brief.
3. **Guards Every Tool Call with Real Chaos & Resilience Middleware (`ResilienceMesh`)**:
   - Retry with capped exponential backoff + Mulberry32 deterministic seeded jitter
   - Per-tool Circuit Breaker state machine (`CLOSED -> OPEN -> HALF_OPEN -> CLOSED`)
   - Token-Bucket Rate Limiter (`wait` and `reject` modes)
   - Per-stage `AbortController` latency budget enforcement (`ABORT_TIMEOUT`)
   - Strict zero-dependency JSON Output Schema Validator (`SchemaValidationError`)
4. **Records a Tamper-Evident SHA-256 Hash-Chained Execution Trace (`TraceLedger`)**: Every stage result, fault recovery, memory state transition, and human checkpoint decision is hash-chained via Web Crypto SHA-256, enabling cryptographic chain verification and byte-exact `headHash` replay parity across both Node CLI and the browser console.

#### How We Built It
- Engineered a zero-dependency pure ESM runtime in `packages/engine/` using universal Web Standard APIs (`globalThis.crypto.subtle`, `AbortController`, `TextEncoder`) so Node CLI and GitHub Pages execute identical code (`scripts/sync-docs.mjs --check` enforces byte-for-byte parity in tests).
- Built a deterministic auto-advancing virtual clock (`createDeterministicClock`) alongside `createRealClock()` so multi-second circuit-breaker cooldowns, backoff jitter, and `AbortController` timeouts execute deterministically in milliseconds during CI tests and `chaos-bench` while producing identical `TraceLedger` hashes in Node and Chrome.
- Built an interactive static console in `docs/` featuring editable JSON bundle tabs, live fault injection, an interactive Circuit Breaker Probe Lab, SVG DAG visualization, stage latency waterfalls, Memory Ledger diffs, Human Checkpoint controls, JSON trace export/import verification, and memory-only BYOK LLM synthesis.

#### Testing & Verification Instructions for Judges
1. **Browser Live Demo**: Visit `https://wwwaang3.github.io/specguard-mesh/` (defaults to `Payment Gateway v2.0.0`, immediately running the DAG, catching 6 breaking schema changes + 4 critical security violations, pausing at a Human Checkpoint, and proving `Replay & Verify Parity` in one click).
2. **Local CLI & Automated Tests**:
   ```bash
   git clone https://github.com/wwwaang3/specguard-mesh.git
   cd specguard-mesh
   /usr/local/bin/node --test test/*.test.mjs
   /usr/local/bin/node cli/specguard.mjs chaos-bench
   /usr/local/bin/node cli/specguard.mjs verify --fixture payment-gateway-v2
   ```

#### Third-Party Components & Disclosure
- **Zero third-party npm runtime dependencies**.
- Uses Node.js built-in modules (`node:test`, `node:fs`, `node:http`, `node:child_process`, etc.) for CLI/tests/sync scripts and Web Standard APIs (`crypto.subtle`, `AbortController`, `fetch`) for the universal engine and browser UI.
- Optional BYOK synthesis (`OpenAI`, `Anthropic`, `Gemini`) runs only when a user provides an ephemeral session key in memory; default mode operates 100% offline.

---

## 2.5-Minute Technical Walkthrough Demo Script

- **0:00 – 0:25 | Problem & Architecture Overview**:
  Show the live console at `https://wwwaang3.github.io/specguard-mesh/`. Explain that SpecGuard Mesh runs the exact same zero-dependency ESM orchestration runtime in both Node.js CLI and the browser—no mocked backend, no thin LLM wrapper. Point out the 4-wave DAG graph (`planner` -> parallel specialists -> `resilience_probe` -> `gatekeeper`).
- **0:25 – 1:05 | Deterministic Specialist Analysis (Payment Gateway v2)**:
  Highlight the pre-loaded `payment-gateway-v2` verification result: `BLOCK` (`100/100` risk). Scroll briefly to Section 5 showing exact OpenAPI JSON Pointers (`/paths/~1v1~1charges~1{chargeId}` removed, required `idempotencyRegion` added via `$ref`, `CRYPTO` enum removed, auth weakened) alongside `SEC-RBAC-WILDCARD`, `SEC-PRIVILEGED-CONTAINER`, `SEC-CORS-WILDCARD`, redacted synthetic credential pattern, and `-7ms` p99 SLO headroom.
- **1:05 – 1:45 | Live Chaos Middleware & Circuit Breaker State Machine**:
  Click the **`Transient 503 + Backoff`** chaos preset chip—watch `contract_diff` automatically retry 3 times using exponential backoff + seeded jitter and recover cleanly. Then click **`Run 3x Failures (Trip OPEN)`** and **`Advance Cooldown & Probe Recovery (HALF_OPEN → CLOSED)`** in the Circuit Breaker Probe Lab to demonstrate live `CLOSED -> OPEN -> HALF_OPEN -> CLOSED` transitions, plus **`Timeout + Schema Error`** proving fail-closed `BLOCK` when `AbortController` budgets or JSON output schemas fail.
- **1:45 – 2:15 | Human Checkpoint Pause/Resume & Byte-Exact SHA-256 Replay**:
  Switch to `Auth Gateway Incident Hotfix` (`CONDITIONAL_HOLD`), inspect the Memory Ledger `stateHashBefore -> stateHashAfter` diffs in Section 4, enter an audit justification, and click **`Override Hold`** (`APPROVED_WITH_OVERRIDE`). Then click **`Replay & Verify Parity`** in Section 6 to confirm the SHA-256 trace chain matches byte-for-byte.
- **2:15 – 2:30 | CLI Parity & Closing**:
  Show terminal running `/usr/local/bin/node --test test/*.test.mjs` (`25/25` passing) and `/usr/local/bin/node cli/specguard.mjs chaos-bench` (`32.87ms` across 7 scenarios), noting the identical SHA-256 `headHash` between CLI and browser.
