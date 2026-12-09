/**
 * Glassbooth Budget & Runaway Loop Guard
 *
 * Enforces deterministic call-burst, spend-cap, and identical-call loop limits
 * per agent. Supports canonical argument hashing (cycle/depth-safe), rolling
 * 24-hour usage tracking, state export/hydration for persistent stores (e.g.
 * Glassbooth Pro SQLite), and automatic compartment sealing via `suspendAgent()`.
 */

import type { AgentId } from './agent_identity.js';
import { getAgent, suspendAgent } from './agent_identity.js';

// ─── Types ────────────────────────────────────────────────────────────────────

export interface AgentBudgetPolicy {
  /** Maximum tool/operation invocations allowed in a rolling 60-second window. */
  maxCallsPerMinute?: number;
  /** Maximum tool/operation invocations allowed in a rolling 60-minute window. */
  maxCallsPerHour?: number;
  /** Maximum cumulative estimated USD spend allowed in a rolling 60-minute window. */
  maxSpendUsdPerHour?: number;
  /** Maximum cumulative estimated USD spend allowed in a rolling 24-hour window. */
  maxSpendUsdPerDay?: number;
  /** Maximum consecutive identical (operation + args) calls before loop kill-switch trips. */
  maxConsecutiveIdenticalCalls?: number;
  /** Automatically call `suspendAgent()` on breach (default: true). */
  autoSealOnBreach?: boolean;
}

export type BudgetBreachType =
  | 'LOOP_DETECTED'
  | 'CALLS_PER_MINUTE'
  | 'CALLS_PER_HOUR'
  | 'SPEND_PER_HOUR'
  | 'SPEND_PER_DAY';

export interface BudgetCheckResult {
  allowed: boolean;
  breachType?: BudgetBreachType;
  reason: string;
  sealed?: boolean;
  usage: AgentBudgetUsage;
}

export interface AgentBudgetUsage {
  callsLastMinute: number;
  callsLastHour: number;
  spendLastHourUsd: number;
  spendLastDayUsd: number;
  consecutiveIdenticalCalls: number;
}

export interface BudgetEvent {
  type: 'budget_breached';
  agent: AgentId;
  operation: string;
  breachType: BudgetBreachType;
  reason: string;
  sealed: boolean;
  usage: AgentBudgetUsage;
  timestamp: number;
}

export interface BudgetCallRecord {
  agent: AgentId;
  timestamp: number;
  operation: string;
  costUsd: number;
  fingerprint: string;
}

export interface SerializedBudgetState {
  policies: Record<AgentId, AgentBudgetPolicy>;
  calls: BudgetCallRecord[];
}

type BudgetListener = (event: BudgetEvent) => void;
type BudgetCallListener = (record: BudgetCallRecord) => void;

// ─── Canonical Argument Fingerprinting ────────────────────────────────────────

const MAX_CANONICAL_DEPTH = 8;
const MAX_CANONICAL_LEN = 4096;
const MAX_CANONICAL_NODES = 1000;

function canonicalizeValue(
  val: unknown,
  depth: number,
  seen: WeakSet<object>,
  budget: { remaining: number }
): unknown {
  if (budget.remaining <= 0) return '[MaxNodes]';
  budget.remaining--;

  if (val === null || val === undefined) return val;
  if (typeof val === 'boolean' || typeof val === 'number' || typeof val === 'string') return val;
  if (typeof val === 'bigint') return val.toString();
  if (typeof val !== 'object') return String(val);

  if (depth >= MAX_CANONICAL_DEPTH) return '[MaxDepth]';
  if (seen.has(val)) return '[Circular]';
  seen.add(val);

  try {
    if (Array.isArray(val)) {
      return val.slice(0, 100).map(item => canonicalizeValue(item, depth + 1, seen, budget));
    }
    // Null-prototype object ensures own keys like "__proto__" serialize deterministically without mutating prototype
    const sorted = Object.create(null) as Record<string, unknown>;
    const keys = Object.keys(val as Record<string, unknown>).sort().slice(0, 100);
    for (const k of keys) {
      sorted[k] = canonicalizeValue((val as Record<string, unknown>)[k], depth + 1, seen, budget);
    }
    return sorted;
  } finally {
    seen.delete(val);
  }
}

/**
 * Deterministic, key-order-independent serializer for loop fingerprinting.
 * Safely guards against circular references, __proto__ keys, deep/diamond DAG nesting, BigInt, and huge blobs.
 */
export function canonicalizeArgs(args: unknown): string {
  try {
    const normalized = canonicalizeValue(args, 0, new WeakSet<object>(), { remaining: MAX_CANONICAL_NODES });
    const json = JSON.stringify(normalized) ?? '';
    return json.length > MAX_CANONICAL_LEN ? json.slice(0, MAX_CANONICAL_LEN) : json;
  } catch {
    return '[Unserializable]';
  }
}

// ─── State ────────────────────────────────────────────────────────────────────

interface CallRecord {
  timestamp: number;
  operation: string;
  costUsd: number;
  fingerprint: string;
}

const ONE_MINUTE_MS = 60_000;
const ONE_HOUR_MS = 3_600_000;
const ONE_DAY_MS = 86_400_000;

const budgetPolicies = new Map<AgentId, AgentBudgetPolicy>();
const callHistory = new Map<AgentId, CallRecord[]>();
const budgetListeners: BudgetListener[] = [];
const budgetCallListeners: BudgetCallListener[] = [];

function emitBudgetEvent(event: BudgetEvent): void {
  for (const listener of budgetListeners) {
    try {
      listener(event);
    } catch {
      // Isolate observer failures
    }
  }
}

function emitBudgetCall(record: BudgetCallRecord): void {
  for (const listener of budgetCallListeners) {
    try {
      listener(record);
    } catch {
      // Isolate observer failures
    }
  }
}

function pruneHistory(agent: AgentId, now: number): CallRecord[] {
  const existing = callHistory.get(agent) ?? [];
  const cutoff = now - ONE_DAY_MS;
  const pruned = existing.filter(r => r.timestamp > cutoff);
  callHistory.set(agent, pruned);
  return pruned;
}

function computeUsage(records: CallRecord[], now: number, nextFingerprint?: string): AgentBudgetUsage {
  let callsLastMinute = 0;
  let callsLastHour = 0;
  let spendLastHourUsd = 0;
  let spendLastDayUsd = 0;

  for (const r of records) {
    const age = now - r.timestamp;
    if (age <= ONE_MINUTE_MS) callsLastMinute++;
    if (age <= ONE_HOUR_MS) {
      callsLastHour++;
      spendLastHourUsd += r.costUsd;
    }
    if (age <= ONE_DAY_MS) {
      spendLastDayUsd += r.costUsd;
    }
  }

  let consecutiveIdenticalCalls = 0;
  const targetFp = nextFingerprint ?? records[records.length - 1]?.fingerprint;
  if (targetFp !== undefined) {
    for (let i = records.length - 1; i >= 0; i--) {
      if (records[i].fingerprint === targetFp) {
        consecutiveIdenticalCalls++;
      } else {
        break;
      }
    }
  }

  return {
    callsLastMinute,
    callsLastHour,
    spendLastHourUsd: Number(spendLastHourUsd.toFixed(6)),
    spendLastDayUsd: Number(spendLastDayUsd.toFixed(6)),
    consecutiveIdenticalCalls,
  };
}

// ─── Public API ───────────────────────────────────────────────────────────────

export function onBudgetEvent(listener: BudgetListener): () => void {
  budgetListeners.push(listener);
  return () => {
    const idx = budgetListeners.indexOf(listener);
    if (idx >= 0) budgetListeners.splice(idx, 1);
  };
}

export function onBudgetCallRecorded(listener: BudgetCallListener): () => void {
  budgetCallListeners.push(listener);
  return () => {
    const idx = budgetCallListeners.indexOf(listener);
    if (idx >= 0) budgetCallListeners.splice(idx, 1);
  };
}

export function setAgentBudget(agent: AgentId, policy: AgentBudgetPolicy): void {
  budgetPolicies.set(agent, { ...policy });
}

export function removeAgentBudget(agent: AgentId): boolean {
  return budgetPolicies.delete(agent);
}

export function getAgentBudget(agent: AgentId): AgentBudgetPolicy | undefined {
  const p = budgetPolicies.get(agent);
  return p ? { ...p } : undefined;
}

export function getAllBudgetPolicies(): Record<AgentId, AgentBudgetPolicy> {
  const out = Object.create(null) as Record<AgentId, AgentBudgetPolicy>;
  for (const [agent, policy] of budgetPolicies.entries()) {
    out[agent] = { ...policy };
  }
  return out;
}

export function exportBudgetState(): SerializedBudgetState {
  const now = Date.now();
  const calls: BudgetCallRecord[] = [];
  for (const agent of callHistory.keys()) {
    const records = pruneHistory(agent, now);
    for (const r of records) {
      calls.push({ agent, ...r });
    }
  }
  return {
    policies: getAllBudgetPolicies(),
    calls,
  };
}

export function hydrateBudgetState(state: Partial<SerializedBudgetState>): void {
  const now = Date.now();
  const cutoff = now - ONE_DAY_MS;
  if (state.policies) {
    for (const [agent, policy] of Object.entries(state.policies)) {
      budgetPolicies.set(agent, { ...policy });
    }
  }
  if (state.calls) {
    for (const c of state.calls) {
      // Strictly reject NaN / negative / stale records so corrupted storage can never poison spend sums to NaN
      if (
        !c ||
        typeof c.agent !== 'string' ||
        !Number.isFinite(c.timestamp) ||
        c.timestamp <= cutoff ||
        !Number.isFinite(c.costUsd) ||
        c.costUsd < 0
      ) {
        continue;
      }
      const list = callHistory.get(c.agent) ?? [];
      list.push({
        timestamp: c.timestamp,
        operation: String(c.operation ?? ''),
        costUsd: c.costUsd,
        fingerprint: String(c.fingerprint ?? ''),
      });
      callHistory.set(c.agent, list);
    }
    for (const [agent, list] of callHistory.entries()) {
      list.sort((a, b) => a.timestamp - b.timestamp);
      callHistory.set(agent, list);
    }
  }
}

/** Strictly read-only budget & rolling usage snapshot (never mutates callHistory map). */
export function getAgentBudgetStatus(agent: AgentId): {
  policy: AgentBudgetPolicy | undefined;
  usage: AgentBudgetUsage;
} {
  const now = Date.now();
  const cutoff = now - ONE_DAY_MS;
  const existing = callHistory.get(agent);
  const records = existing ? existing.filter(r => r.timestamp > cutoff) : [];
  return {
    policy: getAgentBudget(agent),
    usage: computeUsage(records, now),
  };
}

export interface BudgetCheckOptions {
  /** Override whether a breach can auto-seal the compartment (false in MCP audit mode). Default: true. */
  allowAutoSeal?: boolean;
  /** Override whether breach events are broadcast to `onBudgetEvent` listeners. Default: true. */
  emitEvents?: boolean;
}

/**
 * Evaluate and record an operation against the agent's configured budget & loop
 * limits. If no budget policy is configured for `agent`, records usage and allows.
 */
export function recordAndCheckBudget(
  agent: AgentId,
  operation: string,
  estimatedCostUsd = 0,
  argsSignature = '',
  options: BudgetCheckOptions = {}
): BudgetCheckResult {
  const now = Date.now();
  const cost = Number.isFinite(estimatedCostUsd) && estimatedCostUsd > 0 ? estimatedCostUsd : 0;
  const fingerprint = `${operation}::${argsSignature}`;
  const records = pruneHistory(agent, now);
  const policy = budgetPolicies.get(agent);

  const projectedUsage = computeUsage(records, now, fingerprint);
  const nextCallsMin = projectedUsage.callsLastMinute + 1;
  const nextCallsHour = projectedUsage.callsLastHour + 1;
  const nextSpendHour = Number((projectedUsage.spendLastHourUsd + cost).toFixed(6));
  const nextSpendDay = Number((projectedUsage.spendLastDayUsd + cost).toFixed(6));
  const nextIdentical = projectedUsage.consecutiveIdenticalCalls + 1;

  const allowAutoSeal = options.allowAutoSeal !== false;
  const emitEvents = options.emitEvents !== false;

  const fail = (breachType: BudgetBreachType, reason: string): BudgetCheckResult => {
    let sealed = false;
    if (allowAutoSeal && policy?.autoSealOnBreach !== false) {
      const identity = getAgent(agent);
      if (identity && identity.state === 'active') {
        suspendAgent(agent, `Budget/loop kill-switch (${breachType}): ${reason}`);
        sealed = true;
      }
    }
    if (emitEvents) {
      emitBudgetEvent({
        type: 'budget_breached',
        agent,
        operation,
        breachType,
        reason,
        sealed,
        usage: projectedUsage,
        timestamp: now,
      });
    }
    return {
      allowed: false,
      breachType,
      reason,
      sealed,
      usage: projectedUsage,
    };
  };

  if (policy) {
    if (
      policy.maxConsecutiveIdenticalCalls !== undefined &&
      nextIdentical > policy.maxConsecutiveIdenticalCalls
    ) {
      return fail(
        'LOOP_DETECTED',
        `Runaway loop detected for "${agent}": "${operation}" repeated ${nextIdentical} consecutive times (limit: ${policy.maxConsecutiveIdenticalCalls})`
      );
    }

    if (policy.maxCallsPerMinute !== undefined && nextCallsMin > policy.maxCallsPerMinute) {
      return fail(
        'CALLS_PER_MINUTE',
        `Per-minute call burst limit exceeded for "${agent}": ${nextCallsMin} > ${policy.maxCallsPerMinute}/min`
      );
    }

    if (policy.maxCallsPerHour !== undefined && nextCallsHour > policy.maxCallsPerHour) {
      return fail(
        'CALLS_PER_HOUR',
        `Hourly call limit exceeded for "${agent}": ${nextCallsHour} > ${policy.maxCallsPerHour}/hr`
      );
    }

    if (policy.maxSpendUsdPerHour !== undefined && nextSpendHour > policy.maxSpendUsdPerHour) {
      return fail(
        'SPEND_PER_HOUR',
        `Hourly spend cap exceeded for "${agent}": $${nextSpendHour.toFixed(4)} > $${policy.maxSpendUsdPerHour.toFixed(4)}/hr`
      );
    }

    if (policy.maxSpendUsdPerDay !== undefined && nextSpendDay > policy.maxSpendUsdPerDay) {
      return fail(
        'SPEND_PER_DAY',
        `Daily spend cap exceeded for "${agent}": $${nextSpendDay.toFixed(4)} > $${policy.maxSpendUsdPerDay.toFixed(4)}/day`
      );
    }
  }

  const entry: CallRecord = {
    timestamp: now,
    operation,
    costUsd: cost,
    fingerprint,
  };
  records.push(entry);
  callHistory.set(agent, records);
  emitBudgetCall({ agent, ...entry });

  return {
    allowed: true,
    reason: 'Within budget and loop limits',
    usage: {
      callsLastMinute: nextCallsMin,
      callsLastHour: nextCallsHour,
      spendLastHourUsd: nextSpendHour,
      spendLastDayUsd: nextSpendDay,
      consecutiveIdenticalCalls: nextIdentical,
    },
  };
}

export function resetBudgetState(): void {
  budgetPolicies.clear();
  callHistory.clear();
  budgetListeners.length = 0;
  budgetCallListeners.length = 0;
}
