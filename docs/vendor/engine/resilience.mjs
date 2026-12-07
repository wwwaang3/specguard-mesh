/**
 * Chaos & Resilience Guardrail Runtime:
 * - Deterministic Seeded PRNG (Mulberry32)
 * - Real & Deterministic Auto-Advancing Virtual Clocks
 * - Token-Bucket Rate Limiter (wait or reject modes)
 * - Per-Tool Circuit Breaker State Machine (CLOSED -> OPEN -> HALF_OPEN -> CLOSED)
 * - Retry with Capped Exponential Backoff + Deterministic Seeded Jitter
 * - Per-Stage Latency Budget & AbortController Timeout Enforcer
 * - Strict Structured JSON Output Schema Validation
 * - Deterministic Fault Injector for chaos testing & live simulation
 */

import { assertStructuredOutput } from './schema-validator.mjs';

export class ToolFaultError extends Error {
  /**
   * @param {string} message
   * @param {{ code?: string, statusCode?: number, retryable?: boolean }} [opts]
   */
  constructor(message, opts = {}) {
    super(message);
    this.name = 'ToolFaultError';
    this.code = opts.code || 'TRANSIENT_TOOL_ERROR';
    this.statusCode = opts.statusCode ?? 503;
    this.retryable = opts.retryable ?? true;
  }
}

export class TimeoutError extends Error {
  /**
   * @param {string} message
   * @param {number} budgetMs
   */
  constructor(message, budgetMs) {
    super(message);
    this.name = 'TimeoutError';
    this.code = 'ABORT_TIMEOUT';
    this.budgetMs = budgetMs;
    this.retryable = true;
  }
}

export class CircuitOpenError extends Error {
  /**
   * @param {string} toolName
   * @param {number} cooldownRemainingMs
   */
  constructor(toolName, cooldownRemainingMs) {
    super(`Circuit breaker OPEN for tool "${toolName}" (${cooldownRemainingMs}ms cooldown remaining)`);
    this.name = 'CircuitOpenError';
    this.code = 'CIRCUIT_OPEN';
    this.toolName = toolName;
    this.cooldownRemainingMs = cooldownRemainingMs;
    this.retryable = false;
  }
}

export class RateLimitError extends Error {
  /**
   * @param {string} toolName
   * @param {number} retryAfterMs
   */
  constructor(toolName, retryAfterMs) {
    super(`Rate limit exceeded for tool "${toolName}" (retry after ${retryAfterMs}ms)`);
    this.name = 'RateLimitError';
    this.code = 'RATE_LIMITED';
    this.toolName = toolName;
    this.retryAfterMs = retryAfterMs;
    this.retryable = true;
  }
}

/**
 * Deterministic Mulberry32 PRNG returning floats in [0, 1).
 * @param {number} seed
 * @returns {() => number}
 */
export function createSeededRng(seed = 42) {
  let state = (Number(seed) >>> 0) || 1;
  return function nextFloat() {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/**
 * Real wall/monotonic clock for live CLI and browser console.
 */
export function createRealClock() {
  return {
    kind: 'real',
    now() {
      return Date.now();
    },
    sleep(ms, signal) {
      if (ms <= 0) return Promise.resolve();
      if (signal?.aborted) {
        return Promise.reject(signal.reason || new TimeoutError('Operation aborted', ms));
      }
      return new Promise((resolve, reject) => {
        const onAbort = () => {
          clearTimeout(timer);
          reject(signal.reason || new TimeoutError('Operation aborted', ms));
        };
        const timer = setTimeout(() => {
          signal?.removeEventListener('abort', onAbort);
          resolve();
        }, ms);
        signal?.addEventListener('abort', onAbort, { once: true });
      });
    },
    setTimer(fn, ms) {
      return setTimeout(fn, ms);
    },
    clearTimer(id) {
      clearTimeout(id);
    },
  };
}

/**
 * Deterministic auto-advancing virtual clock for fast, reproducible testing and chaos-bench.
 * Pending timers fire in strict earliest-deadline order without real wall-clock waiting.
 * @param {number} [startMs]
 */
export function createDeterministicClock(startMs = 1700000000000) {
  let currentMs = startMs;
  let nextId = 1;
  let seqCounter = 0;
  let pumpScheduled = false;
  /** @type {Array<{ id: number, fireAt: number, seq: number, fn: () => void }>} */
  const timers = [];

  function schedulePump() {
    if (pumpScheduled || timers.length === 0) return;
    pumpScheduled = true;
    setTimeout(() => {
      pumpScheduled = false;
      if (timers.length === 0) return;
      timers.sort((a, b) => (a.fireAt - b.fireAt) || (a.seq - b.seq));
      const next = timers.shift();
      if (!next) return;
      if (next.fireAt > currentMs) {
        currentMs = next.fireAt;
      }
      try {
        next.fn();
      } finally {
        if (timers.length > 0) {
          schedulePump();
        }
      }
    }, 0);
  }

  return {
    kind: 'deterministic',
    now() {
      return currentMs;
    },
    advance(ms) {
      currentMs += Math.max(0, ms);
    },
    setTimer(fn, ms) {
      const id = nextId++;
      timers.push({
        id,
        fireAt: currentMs + Math.max(0, ms),
        seq: seqCounter++,
        fn,
      });
      schedulePump();
      return id;
    },
    clearTimer(id) {
      const idx = timers.findIndex((t) => t.id === id);
      if (idx !== -1) {
        timers.splice(idx, 1);
      }
    },
    sleep(ms, signal) {
      if (signal?.aborted) {
        return Promise.reject(signal.reason || new TimeoutError('Operation aborted', ms));
      }
      if (ms <= 0) {
        return Promise.resolve();
      }
      return new Promise((resolve, reject) => {
        const onAbort = () => {
          this.clearTimer(timerId);
          reject(signal.reason || new TimeoutError('Operation aborted', ms));
        };
        const timerId = this.setTimer(() => {
          signal?.removeEventListener('abort', onAbort);
          resolve();
        }, ms);
        signal?.addEventListener('abort', onAbort, { once: true });
      });
    },
  };
}

/**
 * Token-Bucket Rate Limiter supporting wait & reject modes.
 */
export class TokenBucket {
  /**
   * @param {{
   *   toolName: string,
   *   capacity?: number,
   *   refillRatePerSec?: number,
   *   mode?: 'wait' | 'reject',
   *   maxWaitMs?: number,
   *   initialTokens?: number,
   *   nowMs?: number
   * }} config
   */
  constructor(config) {
    this.toolName = config.toolName;
    this.capacity = config.capacity ?? 8;
    this.refillRatePerSec = config.refillRatePerSec ?? 20;
    this.mode = config.mode || 'wait';
    this.maxWaitMs = config.maxWaitMs ?? 2000;
    this.tokens = config.initialTokens ?? this.capacity;
    this.lastRefillMs = config.nowMs ?? 0;
    this.stats = {
      allowed: 0,
      throttled: 0,
      rejected: 0,
      totalWaitMs: 0,
    };
  }

  /**
   * Refills bucket proportionally to elapsed time.
   * @param {number} nowMs
   */
  refill(nowMs) {
    if (this.lastRefillMs === 0) {
      this.lastRefillMs = nowMs;
      return;
    }
    const elapsedMs = Math.max(0, nowMs - this.lastRefillMs);
    if (elapsedMs > 0) {
      const added = (elapsedMs / 1000) * this.refillRatePerSec;
      this.tokens = Math.min(this.capacity, this.tokens + added);
      this.lastRefillMs = nowMs;
    }
  }

  /**
   * Forces token depletion (used by burst fault injection).
   * @param {number} nowMs
   * @param {number} [remaining]
   */
  drain(nowMs, remaining = 0) {
    this.lastRefillMs = nowMs;
    this.tokens = Math.max(0, Math.min(this.capacity, remaining));
  }

  /**
   * Acquires cost tokens from the bucket.
   * @param {number} cost
   * @param {{ clock: ReturnType<typeof createRealClock>, signal?: AbortSignal }} ctx
   */
  async acquire(cost, { clock, signal }) {
    this.refill(clock.now());
    if (this.tokens >= cost) {
      this.tokens -= cost;
      this.stats.allowed += 1;
      return { waitedMs: 0, tokensRemaining: Number(this.tokens.toFixed(3)) };
    }

    const deficit = cost - this.tokens;
    const waitMs = Math.ceil((deficit / Math.max(0.001, this.refillRatePerSec)) * 1000);

    if (this.mode === 'reject' || waitMs > this.maxWaitMs) {
      this.stats.rejected += 1;
      throw new RateLimitError(this.toolName, waitMs);
    }

    this.stats.throttled += 1;
    this.stats.totalWaitMs += waitMs;
    await clock.sleep(waitMs, signal);
    this.refill(clock.now());

    if (this.tokens >= cost) {
      this.tokens -= cost;
      this.stats.allowed += 1;
      return { waitedMs: waitMs, tokensRemaining: Number(this.tokens.toFixed(3)) };
    }

    this.tokens = Math.max(0, this.tokens - cost);
    this.stats.allowed += 1;
    return { waitedMs: waitMs, tokensRemaining: Number(this.tokens.toFixed(3)) };
  }

  snapshot(nowMs) {
    if (typeof nowMs === 'number') {
      this.refill(nowMs);
    }
    return {
      toolName: this.toolName,
      capacity: this.capacity,
      refillRatePerSec: this.refillRatePerSec,
      mode: this.mode,
      tokensRemaining: Number(this.tokens.toFixed(3)),
      ...this.stats,
    };
  }
}

/**
 * Per-Tool Circuit Breaker state machine: CLOSED -> OPEN -> HALF_OPEN -> CLOSED.
 */
export class CircuitBreaker {
  /**
   * @param {{
   *   toolName: string,
   *   failureThreshold?: number,
   *   cooldownMs?: number,
   *   halfOpenSuccessThreshold?: number
   * }} config
   */
  constructor(config) {
    this.toolName = config.toolName;
    this.failureThreshold = config.failureThreshold ?? 3;
    this.cooldownMs = config.cooldownMs ?? 3000;
    this.halfOpenSuccessThreshold = config.halfOpenSuccessThreshold ?? 1;

    /** @type {'CLOSED' | 'OPEN' | 'HALF_OPEN'} */
    this.state = 'CLOSED';
    this.consecutiveFailures = 0;
    this.totalFailures = 0;
    this.totalSuccesses = 0;
    this.shortCircuits = 0;
    this.openedAtMs = null;
    this.halfOpenSuccesses = 0;
    this.halfOpenInFlight = 0;
    /** @type {Array<{ from: string, to: string, reason: string, atMs: number }>} */
    this.transitions = [];
  }

  /**
   * @param {'CLOSED' | 'OPEN' | 'HALF_OPEN'} nextState
   * @param {string} reason
   * @param {number} atMs
   */
  #transition(nextState, reason, atMs) {
    if (this.state === nextState) return;
    this.transitions.push({
      from: this.state,
      to: nextState,
      reason,
      atMs,
    });
    this.state = nextState;
  }

  /**
   * Evaluates circuit state before invoking tool.
   * @param {number} nowMs
   */
  beforeCall(nowMs) {
    if (this.state === 'OPEN') {
      const elapsed = nowMs - (this.openedAtMs ?? nowMs);
      if (elapsed >= this.cooldownMs) {
        this.halfOpenSuccesses = 0;
        this.halfOpenInFlight = 1;
        this.#transition('HALF_OPEN', 'COOLDOWN_ELAPSED', nowMs);
        return;
      }
      this.shortCircuits += 1;
      throw new CircuitOpenError(this.toolName, Math.max(0, this.cooldownMs - elapsed));
    }

    if (this.state === 'HALF_OPEN') {
      if (this.halfOpenInFlight >= 1) {
        this.shortCircuits += 1;
        throw new CircuitOpenError(this.toolName, 0);
      }
      this.halfOpenInFlight += 1;
    }
  }

  /**
   * Records successful tool completion.
   * @param {number} nowMs
   */
  onSuccess(nowMs) {
    this.totalSuccesses += 1;
    this.consecutiveFailures = 0;
    if (this.state === 'HALF_OPEN') {
      this.halfOpenInFlight = Math.max(0, this.halfOpenInFlight - 1);
      this.halfOpenSuccesses += 1;
      if (this.halfOpenSuccesses >= this.halfOpenSuccessThreshold) {
        this.openedAtMs = null;
        this.#transition('CLOSED', 'HALF_OPEN_PROBE_SUCCEEDED', nowMs);
      }
    }
  }

  /**
   * Records tool failure and updates state machine.
   * @param {number} nowMs
   * @param {string} reason
   */
  onFailure(nowMs, reason) {
    this.totalFailures += 1;
    this.consecutiveFailures += 1;
    if (this.state === 'HALF_OPEN') {
      this.halfOpenInFlight = Math.max(0, this.halfOpenInFlight - 1);
      this.openedAtMs = nowMs;
      this.#transition('OPEN', `HALF_OPEN_PROBE_FAILED:${reason}`, nowMs);
      return;
    }
    if (this.state === 'CLOSED' && this.consecutiveFailures >= this.failureThreshold) {
      this.openedAtMs = nowMs;
      this.#transition('OPEN', `FAILURE_THRESHOLD_REACHED:${reason}`, nowMs);
    }
  }

  snapshot() {
    return {
      toolName: this.toolName,
      state: this.state,
      failureThreshold: this.failureThreshold,
      cooldownMs: this.cooldownMs,
      consecutiveFailures: this.consecutiveFailures,
      totalFailures: this.totalFailures,
      totalSuccesses: this.totalSuccesses,
      shortCircuits: this.shortCircuits,
      transitions: structuredClone(this.transitions),
    };
  }
}

/**
 * Configurable per-tool fault injector for chaos testing & live fault injection.
 */
export class FaultInjector {
  /**
   * @param {Record<string, object>} [rules]
   */
  constructor(rules = {}) {
    /** @type {Map<string, object>} */
    this.rules = new Map();
    /** @type {Map<string, number>} */
    this.callCounts = new Map();
    /** @type {Set<string>} */
    this.burstApplied = new Set();

    for (const [toolName, rule] of Object.entries(rules)) {
      this.setRule(toolName, rule);
    }
  }

  /**
   * @param {string} toolName
   * @param {object} rule
   */
  setRule(toolName, rule) {
    this.rules.set(toolName, { ...(this.rules.get(toolName) || {}), ...rule });
  }

  /**
   * @param {string} toolName
   */
  clearRule(toolName) {
    this.rules.delete(toolName);
    this.callCounts.delete(toolName);
    this.burstApplied.delete(toolName);
  }

  /**
   * Executes configured faults for an invocation attempt.
   * @param {string} toolName
   * @param {{ clock: ReturnType<typeof createRealClock>, signal?: AbortSignal, tokenBucket: TokenBucket }} ctx
   */
  async beforeExecute(toolName, ctx) {
    const rule = this.rules.get(toolName);
    if (!rule) return { injectMalformed: false };

    const count = (this.callCounts.get(toolName) || 0) + 1;
    this.callCounts.set(toolName, count);

    if (rule.rateLimitBurst && !this.burstApplied.has(toolName)) {
      this.burstApplied.add(toolName);
      ctx.tokenBucket.drain(ctx.clock.now(), 0);
    }

    if (rule.latencySpikeMs && rule.latencySpikeMs > 0) {
      const spikeCount = rule.latencySpikeCount ?? Infinity;
      if (count <= spikeCount) {
        await ctx.clock.sleep(rule.latencySpikeMs, ctx.signal);
      }
    }

    if (rule.hardOutage) {
      throw new ToolFaultError(
        `Injected hard outage on ${toolName} (attempt #${count})`,
        { code: 'HARD_OUTAGE', statusCode: rule.errorStatus || 503, retryable: true }
      );
    }

    if (typeof rule.transientFailures === 'number' && count <= rule.transientFailures) {
      throw new ToolFaultError(
        `Injected transient HTTP ${rule.errorStatus || 503} on ${toolName} (attempt ${count}/${rule.transientFailures})`,
        { code: `TRANSIENT_HTTP_${rule.errorStatus || 503}`, statusCode: rule.errorStatus || 503, retryable: true }
      );
    }

    const malformedLimit = typeof rule.malformedCount === 'number' ? rule.malformedCount : (rule.malformedOutput ? Infinity : 0);
    return {
      injectMalformed: count <= malformedLimit,
    };
  }
}

/**
 * Computes exponential backoff + deterministic seeded jitter.
 * @param {{ attempt: number, baseDelayMs: number, maxDelayMs: number, jitterRatio: number, rng: () => number }} params
 * @returns {{ backoffMs: number, jitterMs: number, delayMs: number }}
 */
export function computeBackoffDelay({ attempt, baseDelayMs, maxDelayMs, jitterRatio, rng }) {
  const exponential = Math.min(maxDelayMs, baseDelayMs * (2 ** Math.max(0, attempt - 1)));
  const maxJitter = Math.round(exponential * jitterRatio);
  const jitterMs = maxJitter > 0 ? Math.round(rng() * maxJitter) : 0;
  const delayMs = Math.min(maxDelayMs, exponential + jitterMs);
  return { backoffMs: exponential, jitterMs, delayMs };
}

/**
 * Coordinates Resilience Guardrails around all specialist tool invocations.
 */
export class ResilienceMesh {
  /**
   * @param {{
   *   seed?: number,
   *   clock?: ReturnType<typeof createRealClock>,
   *   retry?: { maxRetries?: number, baseDelayMs?: number, maxDelayMs?: number, jitterRatio?: number },
   *   circuitBreaker?: { failureThreshold?: number, cooldownMs?: number, halfOpenSuccessThreshold?: number },
   *   rateLimiter?: { capacity?: number, refillRatePerSec?: number, mode?: 'wait' | 'reject', maxWaitMs?: number },
   *   defaultLatencyBudgetMs?: number,
   *   faults?: Record<string, object>,
   *   onEvent?: (event: object) => Promise<void> | void
   * }} [options]
   */
  constructor(options = {}) {
    this.seed = options.seed ?? 42;
    this.rng = createSeededRng(this.seed);
    this.clock = options.clock || createRealClock();
    this.retryConfig = {
      maxRetries: options.retry?.maxRetries ?? 2,
      baseDelayMs: options.retry?.baseDelayMs ?? 40,
      maxDelayMs: options.retry?.maxDelayMs ?? 500,
      jitterRatio: options.retry?.jitterRatio ?? 0.25,
    };
    this.cbDefaults = {
      failureThreshold: options.circuitBreaker?.failureThreshold ?? 3,
      cooldownMs: options.circuitBreaker?.cooldownMs ?? 2000,
      halfOpenSuccessThreshold: options.circuitBreaker?.halfOpenSuccessThreshold ?? 1,
    };
    this.rlDefaults = {
      capacity: options.rateLimiter?.capacity ?? 10,
      refillRatePerSec: options.rateLimiter?.refillRatePerSec ?? 25,
      mode: options.rateLimiter?.mode || 'wait',
      maxWaitMs: options.rateLimiter?.maxWaitMs ?? 1500,
    };
    this.defaultLatencyBudgetMs = options.defaultLatencyBudgetMs ?? 1000;
    this.faultInjector = new FaultInjector(options.faults || {});
    this.onEvent = options.onEvent || null;

    /** @type {Map<string, CircuitBreaker>} */
    this.circuitBreakers = new Map();
    /** @type {Map<string, TokenBucket>} */
    this.tokenBuckets = new Map();
    /** @type {Array<object>} */
    this.invocations = [];
  }

  /**
   * @param {string} toolName
   * @param {object} [overrides]
   * @returns {CircuitBreaker}
   */
  getCircuitBreaker(toolName, overrides = {}) {
    if (!this.circuitBreakers.has(toolName)) {
      this.circuitBreakers.set(
        toolName,
        new CircuitBreaker({
          toolName,
          ...this.cbDefaults,
          ...(overrides.circuitBreaker || {}),
        })
      );
    }
    return /** @type {CircuitBreaker} */ (this.circuitBreakers.get(toolName));
  }

  /**
   * @param {string} toolName
   * @param {object} [overrides]
   * @returns {TokenBucket}
   */
  getTokenBucket(toolName, overrides = {}) {
    if (!this.tokenBuckets.has(toolName)) {
      this.tokenBuckets.set(
        toolName,
        new TokenBucket({
          toolName,
          ...this.rlDefaults,
          ...(overrides.rateLimiter || {}),
          nowMs: this.clock.now(),
        })
      );
    }
    return /** @type {TokenBucket} */ (this.tokenBuckets.get(toolName));
  }

  /**
   * Runs fn(signal) with strict per-stage AbortController latency budget.
   * @template T
   * @param {number} budgetMs
   * @param {(signal: AbortSignal) => Promise<T>} fn
   * @returns {Promise<T>}
   */
  async #runWithBudget(budgetMs, fn) {
    const controller = new AbortController();
    let timerId = null;

    const timeoutPromise = new Promise((_, reject) => {
      timerId = this.clock.setTimer(() => {
        const err = new TimeoutError(`Latency budget of ${budgetMs}ms exceeded`, budgetMs);
        controller.abort(err);
        reject(err);
      }, budgetMs);
    });

    try {
      return await Promise.race([fn(controller.signal), timeoutPromise]);
    } finally {
      if (timerId !== null) {
        this.clock.clearTimer(timerId);
      }
    }
  }

  /**
   * Executes a specialist tool wrapped by all resilience guardrails.
   * @template T
   * @param {{
   *   nodeId: string,
   *   toolName: string,
   *   input: unknown,
   *   outputSchema: object,
   *   handler: (input: unknown, ctx: { signal: AbortSignal, attempt: number, clock: ReturnType<typeof createRealClock> }) => Promise<T>,
   *   overrides?: {
   *     maxRetries?: number,
   *     latencyBudgetMs?: number,
   *     circuitBreaker?: object,
   *     rateLimiter?: object
   *   }
   * }} params
   * @returns {Promise<{ output: T, telemetry: object }>}
   */
  async invoke({ nodeId, toolName, input, outputSchema, handler, overrides = {} }) {
    const cb = this.getCircuitBreaker(toolName, overrides);
    const bucket = this.getTokenBucket(toolName, overrides);
    const maxRetries = overrides.maxRetries ?? this.retryConfig.maxRetries;
    const latencyBudgetMs = overrides.latencyBudgetMs ?? this.defaultLatencyBudgetMs;

    const invocationStart = this.clock.now();
    /** @type {Array<object>} */
    const attempts = [];
    let lastError = null;

    for (let attempt = 1; attempt <= maxRetries + 1; attempt += 1) {
      const attemptStart = this.clock.now();
      let rateLimitInfo = { waitedMs: 0, tokensRemaining: bucket.tokens };

      try {
        cb.beforeCall(attemptStart);

        const rawOutput = await this.#runWithBudget(latencyBudgetMs, async (signal) => {
          rateLimitInfo = await bucket.acquire(1, { clock: this.clock, signal });
          const faultOutcome = await this.faultInjector.beforeExecute(toolName, {
            clock: this.clock,
            signal,
            tokenBucket: bucket,
          });
          if (faultOutcome.injectMalformed) {
            return /** @type {T} */ ({
              __malformedFaultPayload: true,
              status: 999,
            });
          }
          return await handler(input, { signal, attempt, clock: this.clock });
        });

        const validated = assertStructuredOutput(outputSchema, rawOutput, `${nodeId}:${toolName}`);
        const attemptEnd = this.clock.now();
        cb.onSuccess(attemptEnd);

        const attemptRecord = {
          attempt,
          status: 'OK',
          durationMs: attemptEnd - attemptStart,
          waitedForTokenMs: rateLimitInfo.waitedMs,
          circuitStateAfter: cb.state,
        };
        attempts.push(attemptRecord);

        const telemetry = {
          nodeId,
          toolName,
          ok: true,
          attemptCount: attempts.length,
          totalDurationMs: attemptEnd - invocationStart,
          attempts,
          circuitBreaker: cb.snapshot(),
          rateLimiter: bucket.snapshot(attemptEnd),
        };
        this.invocations.push(telemetry);
        if (this.onEvent) {
          await this.onEvent({ nodeId, kind: 'TOOL_INVOKED', payload: telemetry });
        }
        return { output: validated, telemetry };
      } catch (err) {
        const attemptEnd = this.clock.now();
        lastError = err;
        const code = err?.code || 'UNKNOWN_ERROR';

        if (code !== 'CIRCUIT_OPEN') {
          cb.onFailure(attemptEnd, code);
        }

        const willRetry = Boolean(err?.retryable) && attempt <= maxRetries && cb.state !== 'OPEN';
        const backoff = willRetry
          ? computeBackoffDelay({
              attempt,
              baseDelayMs: this.retryConfig.baseDelayMs,
              maxDelayMs: this.retryConfig.maxDelayMs,
              jitterRatio: this.retryConfig.jitterRatio,
              rng: this.rng,
            })
          : { backoffMs: 0, jitterMs: 0, delayMs: 0 };

        attempts.push({
          attempt,
          status: 'ERROR',
          errorCode: code,
          errorMessage: err?.message || String(err),
          durationMs: attemptEnd - attemptStart,
          waitedForTokenMs: rateLimitInfo.waitedMs,
          backoffMs: backoff.backoffMs,
          jitterMs: backoff.jitterMs,
          delayMs: backoff.delayMs,
          circuitStateAfter: cb.state,
        });

        if (!willRetry) {
          const telemetry = {
            nodeId,
            toolName,
            ok: false,
            errorCode: code,
            errorMessage: err?.message || String(err),
            attemptCount: attempts.length,
            totalDurationMs: attemptEnd - invocationStart,
            attempts,
            circuitBreaker: cb.snapshot(),
            rateLimiter: bucket.snapshot(attemptEnd),
          };
          this.invocations.push(telemetry);
          if (this.onEvent) {
            await this.onEvent({ nodeId, kind: 'TOOL_FAILED', payload: telemetry });
          }
          err.telemetry = telemetry;
          throw err;
        }

        if (backoff.delayMs > 0) {
          await this.clock.sleep(backoff.delayMs);
        }
      }
    }

    throw lastError;
  }

  /**
   * Captures current resilience state across all tools.
   */
  snapshot() {
    const now = this.clock.now();
    /** @type {Record<string, object>} */
    const circuitBreakers = {};
    for (const [name, cb] of this.circuitBreakers.entries()) {
      circuitBreakers[name] = cb.snapshot();
    }
    /** @type {Record<string, object>} */
    const rateLimiters = {};
    for (const [name, bucket] of this.tokenBuckets.entries()) {
      rateLimiters[name] = bucket.snapshot(now);
    }
    return {
      seed: this.seed,
      circuitBreakers,
      rateLimiters,
      invocations: structuredClone(this.invocations),
    };
  }
}
