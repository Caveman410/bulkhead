/**
 * Glassbooth Transparent MCP Stdio Proxy
 *
 * Sits transparently between any MCP client (Claude Desktop, Cursor, Claude Code,
 * Codex CLI, custom agents) and ANY third-party MCP stdio server without modifying
 * the downstream server's source code.
 *
 * Interception flow for every JSON-RPC 2.0 `tools/call` message:
 *  1. Verify agent HMAC identity & active (non-sealed) state
 *  2. Match tool name against declarative policy rules (`deny` > `requireApproval` > `allow` > `defaultAction`)
 *  3. Check runaway loop & spend budget guard (`recordAndCheckBudget`) — auto-seals on breach
 *  4. For `require_approval`, invoke optional async `onApprovalRequired` hook
 *     (e.g., Glassbooth Pro Control Deck + Slack/Discord) and verify full independent chain
 *  5. Return compliant MCP JSON-RPC error payload on block; forward to downstream only if permitted
 *  6. Spawn downstream MCP server with scrubbed environment (`GLASSBOOTH_SECRET` never leaked)
 */

import { spawn, type ChildProcess } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { createInterface } from 'node:readline';
import type { Readable, Writable } from 'node:stream';
import type { AgentId } from './agent_identity.js';
import { getAgent, initializeAgent, verifyAgent } from './agent_identity.js';
import type { AgentManifest } from './agent_manifest.js';
import { executeApproved, getManifest, registerManifest } from './agent_manifest.js';
import type { AgentBudgetPolicy } from './budget_guard.js';
import { canonicalizeArgs, recordAndCheckBudget, setAgentBudget } from './budget_guard.js';
import type { ApprovalRequestContext, ApprovalResolution, GuardAuditEvent } from './tool_guard.js';
import { buildScrubbedEnv } from '../tools/builtin_tools.js';

// ─── Types ────────────────────────────────────────────────────────────────────

export type McpRuleAction = 'allow' | 'deny' | 'require_approval';
export type McpProxyMode = 'enforce' | 'audit' | 'watch';

/**
 * Normalize `'watch'` (Clear Glass) as an alias of `'audit'` (OBSERVE ONLY — NOT BLOCKING).
 */
export function normalizeMcpProxyMode(mode?: McpProxyMode): 'enforce' | 'audit' {
  return mode === 'audit' || mode === 'watch' ? 'audit' : 'enforce';
}

export interface McpToolAnnotations {
  title?: string;
  readOnlyHint?: boolean;
  destructiveHint?: boolean;
  idempotentHint?: boolean;
  openWorldHint?: boolean;
  [key: string]: unknown;
}

export interface McpToolDefinition {
  name: string;
  title?: string;
  description?: string;
  inputSchema?: unknown;
  outputSchema?: unknown;
  annotations?: McpToolAnnotations;
  [key: string]: unknown;
}

export interface InvisibleUnicodeFinding {
  path: string;
  category:
    | 'unicode_tag'
    | 'variation_selector_supplement'
    | 'variation_selector'
    | 'bidi_override'
    | 'zero_width'
    | 'invisible_format'
    | 'control_char'
    | 'non_nfkc'
    | 'depth_exceeded';
  codePoint: string;
  count: number;
}

export interface PinnedToolEntry {
  sha256: string;
  descriptionPreview?: string;
  fieldHashes?: Record<string, string>;
}

export interface McpToolLockfile {
  version: 1;
  algorithm: 'sha256';
  generatedAt: string;
  tools: Record<string, PinnedToolEntry>;
}

export interface McpToolPinningConfig {
  /** Reject invisible-Unicode / bidi / Unicode-tag smuggling in tools/list and tools/call names. Default: true. */
  blockInvisibleUnicode?: boolean;
  /** Pin clean tools seen in the first tools/list to catch mid-session rug-pulls. Default: true. */
  pinOnFirstSeen?: boolean;
  /** Quarantine tools whose canonical SHA-256 hash drifts from pinned state. Default: true. */
  quarantineOnDrift?: boolean;
  /** Quarantine tools not present in `pinnedTools`. Default: true when `pinnedTools` is defined (including `{}`), else false. */
  quarantineNewTools?: boolean;
  /** Pre-pinned tool definitions (e.g., loaded via `parseMcpToolLockfile`). */
  pinnedTools?: Record<string, PinnedToolEntry>;
}

export interface McpQuarantineRecord {
  toolName: string;
  code: 'TOOL_POISONING_DETECTED' | 'TOOL_DRIFT_DETECTED';
  reason: string;
  expectedSha256?: string;
  actualSha256?: string;
  changedFields?: string[];
  findings?: InvisibleUnicodeFinding[];
  quarantinedAt: number;
}

export interface McpProxyPolicyConfig {
  /** Glassbooth agent compartment ID represented by this MCP client session. */
  agent: AgentId;
  /**
   * Enforcement mode:
   * - `'enforce'` (default, Armed Booth): blocks denied/unapproved/over-budget calls and auto-seals on breach.
   * - `'audit'` / `'watch'` (Clear Glass — OBSERVE ONLY — NOT BLOCKING): shadow discovery mode — never blocks
   *   policy/budget/approval rules and never auto-seals; logs `audit_would_block` events and records observed
   *   tool names for starter policy generation.
   */
  mode?: McpProxyMode;
  /** Action applied to tools that do not match an explicit list. */
  defaultAction: McpRuleAction;
  /** Required independent approvers for tools matching `requireApproval` or `defaultAction: 'require_approval'`. */
  approvalChain?: AgentId[];
  /** Exact tool names or `*` glob patterns explicitly permitted (e.g. `read_*`, `list_*`). */
  allow?: string[];
  /** Exact tool names or `*` glob patterns requiring approval before execution. */
  requireApproval?: string[];
  /** Exact tool names or `*` glob patterns hard-denied (highest precedence). */
  deny?: string[];
  /** Optional estimated USD cost per tool name (or `*` default) fed to budget guard. */
  toolCostsUsd?: Record<string, number>;
  /** Optional call-burst, spend-cap, and runaway loop kill-switch policy. */
  budget?: AgentBudgetPolicy;
  /**
   * Explicit environment variable names to pass through to the downstream MCP
   * server (e.g., `["DATABASE_URL"]`). `GLASSBOOTH_SECRET`, `GLASSBOOTH_APPROVAL_SECRET`,
   * and `GLASSBOOTH_ADMIN_TOKEN` (and any `GLASSBOOTH_*` secret/token) are ALWAYS stripped even if listed.
   */
  passThroughEnv?: string[];
  /** Optional MCP tool-definition SHA-256 pinning, drift quarantine, and invisible-Unicode guard. */
  toolPinning?: McpToolPinningConfig;
}

export interface McpProxyEngineOptions {
  policy: McpProxyPolicyConfig;
  /** Optional override for `policy.mode` (`'enforce'`, `'audit'`, or `'watch'`). */
  mode?: McpProxyMode;
  onApprovalRequired?: (context: ApprovalRequestContext) => Promise<ApprovalResolution>;
  onAudit?: (event: GuardAuditEvent) => void | Promise<void>;
  /** Optional callback invoked whenever a `tools/call` tool name is observed. */
  onToolObserved?: (toolName: string, action: McpRuleAction) => void;
}

export type ProxyInterceptResult =
  | { action: 'forward'; rawLine: string }
  | { action: 'respond'; responseLine: string };

export type ProxyServerInterceptResult =
  | { action: 'forward'; rawLine: string }
  | { action: 'respond'; responseLine: string }
  | { action: 'drop' };

export interface McpProxyEngine {
  handleClientLine(rawLine: string): Promise<ProxyInterceptResult>;
  handleServerLine(rawLine: string): Promise<ProxyServerInterceptResult>;
  getObservedTools(): string[];
  getQuarantinedTools(): Record<string, McpQuarantineRecord>;
  buildToolLockfile(): McpToolLockfile;
  buildDiscoveredPolicy(): McpProxyPolicyConfig;
}

export interface SpawnMcpProxyOptions extends McpProxyEngineOptions {
  command: string;
  args: string[];
  stdin?: Readable;
  stdout?: Writable;
  stderr?: Writable;
}

export interface SpawnedMcpProxy {
  child: ChildProcess;
  engine: McpProxyEngine;
  stop(): void;
}

// ─── Pattern Matching ─────────────────────────────────────────────────────────

const NEVER_PASSTHROUGH_KEYS = new Set([
  'GLASSBOOTH_SECRET',
  'GLASSBOOTH_APPROVAL_SECRET',
  'GLASSBOOTH_ADMIN_TOKEN',
  'SLACK_WEBHOOK_URL',
  'DISCORD_WEBHOOK_URL',
  'GENERIC_WEBHOOK_URL',
  'GENERIC_WEBHOOK_SECRET',
]);

/**
 * Linear-time wildcard matcher supporting `*` across arbitrary characters including newlines.
 * Avoids RegExp backtracking DoS and newline-bypass pitfalls (`.*` without `/s`).
 */
export function matchesToolPattern(toolName: string, pattern: string): boolean {
  if (pattern === '*') return true;
  if (!pattern.includes('*')) return toolName === pattern;

  let ti = 0;
  let pi = 0;
  let starIdx = -1;
  let matchIdx = 0;

  while (ti < toolName.length) {
    if (pi < pattern.length && pattern[pi] === toolName[ti]) {
      ti++;
      pi++;
    } else if (pi < pattern.length && pattern[pi] === '*') {
      starIdx = pi;
      matchIdx = ti;
      pi++;
    } else if (starIdx !== -1) {
      pi = starIdx + 1;
      matchIdx++;
      ti = matchIdx;
    } else {
      return false;
    }
  }

  while (pi < pattern.length && pattern[pi] === '*') {
    pi++;
  }
  return pi === pattern.length;
}

export function resolveMcpToolAction(toolName: string, policy: McpProxyPolicyConfig): McpRuleAction {
  if (policy.deny?.some(p => matchesToolPattern(toolName, p))) return 'deny';
  if (policy.requireApproval?.some(p => matchesToolPattern(toolName, p))) return 'require_approval';
  if (policy.allow?.some(p => matchesToolPattern(toolName, p))) return 'allow';
  return policy.defaultAction;
}

export function resolveMcpToolCostUsd(toolName: string, toolCostsUsd?: Record<string, number>): number {
  if (!toolCostsUsd) return 0;
  if (Object.prototype.hasOwnProperty.call(toolCostsUsd, toolName)) {
    return toolCostsUsd[toolName] ?? 0;
  }
  for (const [pattern, cost] of Object.entries(toolCostsUsd)) {
    if (pattern !== '*' && pattern.includes('*') && matchesToolPattern(toolName, pattern)) {
      return cost;
    }
  }
  return toolCostsUsd['*'] ?? 0;
}

function buildJsonRpcMcpError(id: unknown, code: string, message: string): string {
  return JSON.stringify({
    jsonrpc: '2.0',
    id: id ?? null,
    result: {
      isError: true,
      content: [
        {
          type: 'text',
          text: `[GLASSBOOTH:${code}] ${message}`,
        },
      ],
    },
  });
}

function buildJsonRpcProtocolError(id: unknown, rpcCode: number, glassboothCode: string, message: string): string {
  return JSON.stringify({
    jsonrpc: '2.0',
    id: id ?? null,
    error: {
      code: rpcCode,
      message: `[GLASSBOOTH:${glassboothCode}] ${message}`,
    },
  });
}

const SEALED_BLOCKED_MCP_METHODS = new Set([
  'resources/read',
  'resources/subscribe',
  'prompts/get',
  'sampling/createMessage',
]);

async function emitAuditSafe(
  hook: McpProxyEngineOptions['onAudit'],
  event: GuardAuditEvent
): Promise<void> {
  if (!hook) return;
  try {
    await hook(event);
  } catch {
    // Audit observers must never suppress security enforcement
  }
}

// ─── Tool Definition Pinning, Canonical Hashing & Unicode Poisoning Guard ────

const MAX_TOOL_CANONICAL_DEPTH = 128;
const MAX_PENDING_LIST_IDS = 256;
const TOOL_HASHED_FIELDS = ['title', 'description', 'inputSchema', 'outputSchema', 'annotations'] as const;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;

const INVISIBLE_UNICODE_PATTERNS: Array<{
  category: InvisibleUnicodeFinding['category'];
  pattern: RegExp;
}> = [
  { category: 'unicode_tag', pattern: /[\u{E0000}-\u{E007F}]/gu },
  { category: 'variation_selector_supplement', pattern: /[\u{E0100}-\u{E01EF}]/gu },
  { category: 'variation_selector', pattern: /[\uFE00-\uFE0E]/gu },
  { category: 'bidi_override', pattern: /[\u202A-\u202E\u2066-\u2069\u061C\u200E\u200F]/gu },
  { category: 'zero_width', pattern: /[\u200B\u200C\u2060-\u2064\uFEFF\u00AD\u034F\u180E]/gu },
  { category: 'invisible_format', pattern: /[\u180B-\u180D\u180F\u206A-\u206F\uFFF9-\uFFFB\u17B4\u17B5\u115F\u1160\u3164\uFFA0\u2800]/gu },
  { category: 'control_char', pattern: /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F]/gu },
];

function canonicalizeToolValue(val: unknown, depth: number, seen: WeakSet<object>): unknown {
  if (val === null || val === undefined) return val;
  if (typeof val === 'boolean' || typeof val === 'number' || typeof val === 'string') return val;
  if (typeof val === 'bigint') return val.toString();
  if (typeof val !== 'object') return String(val);

  if (depth >= MAX_TOOL_CANONICAL_DEPTH) {
    throw new Error(`MCP tool definition exceeded maximum nesting depth (${MAX_TOOL_CANONICAL_DEPTH})`);
  }
  if (seen.has(val)) {
    throw new Error('MCP tool definition contains a circular reference');
  }
  seen.add(val);

  try {
    if (Array.isArray(val)) {
      return val.map(item => canonicalizeToolValue(item, depth + 1, seen));
    }
    const obj = val as Record<string, unknown>;
    const sorted = Object.create(null) as Record<string, unknown>;
    for (const k of Object.keys(obj).sort()) {
      const prop = obj[k];
      if (prop === undefined) continue;
      sorted[k] = canonicalizeToolValue(prop, depth + 1, seen);
    }
    return sorted;
  } finally {
    seen.delete(val);
  }
}

/**
 * Deterministic key-sorted JSON serializer for full MCP tool definitions.
 * Unlike loop fingerprinting, this NEVER truncates schemas above 4 KB.
 */
export function canonicalizeToolDefinition(value: unknown): string {
  const normalized = canonicalizeToolValue(value, 0, new WeakSet<object>());
  return JSON.stringify(normalized) ?? 'null';
}

function sha256Hex(input: string): string {
  return createHash('sha256').update(input, 'utf8').digest('hex');
}

export function hashMcpToolDefinition(tool: McpToolDefinition): PinnedToolEntry {
  const fieldHashes = Object.create(null) as Record<string, string>;
  for (const field of TOOL_HASHED_FIELDS) {
    if (tool[field] !== undefined) {
      fieldHashes[field] = sha256Hex(canonicalizeToolDefinition(tool[field]));
    }
  }
  return {
    sha256: sha256Hex(canonicalizeToolDefinition(tool)),
    ...(typeof tool.description === 'string'
      ? { descriptionPreview: tool.description.slice(0, 200) }
      : {}),
    ...(Object.keys(fieldHashes).length > 0 ? { fieldHashes } : {}),
  };
}

function scanStringInvisibleUnicode(
  str: string,
  path: string,
  out: InvisibleUnicodeFinding[]
): void {
  for (const { category, pattern } of INVISIBLE_UNICODE_PATTERNS) {
    const matches = str.match(pattern);
    if (matches && matches.length > 0) {
      const cp = matches[0].codePointAt(0) ?? 0;
      out.push({
        path,
        category,
        codePoint: `U+${cp.toString(16).toUpperCase().padStart(4, '0')}`,
        count: matches.length,
      });
    }
  }
}

/**
 * Recursively scan strings and object keys for zero-width, bidi-override,
 * variation-selector supplement, and Unicode Tag smuggling characters.
 * Legitimate emoji ZWJ (`U+200D`) sequences are intentionally NOT flagged.
 */
export function detectInvisibleUnicode(value: unknown, rootPath = '$'): InvisibleUnicodeFinding[] {
  const findings: InvisibleUnicodeFinding[] = [];
  const seen = new WeakSet<object>();

  const walk = (val: unknown, path: string, depth: number): void => {
    if (val === null || val === undefined) return;
    if (depth > MAX_TOOL_CANONICAL_DEPTH) {
      findings.push({
        path,
        category: 'depth_exceeded',
        codePoint: `DEPTH>${MAX_TOOL_CANONICAL_DEPTH}`,
        count: 1,
      });
      return;
    }
    if (typeof val === 'string') {
      scanStringInvisibleUnicode(val, path, findings);
      return;
    }
    if (typeof val !== 'object') return;
    if (seen.has(val)) return;
    seen.add(val);

    try {
      if (Array.isArray(val)) {
        for (let i = 0; i < val.length; i++) {
          walk(val[i], `${path}[${i}]`, depth + 1);
        }
        return;
      }
      const obj = val as Record<string, unknown>;
      for (const k of Object.keys(obj)) {
        scanStringInvisibleUnicode(k, `${path}.__key__`, findings);
        walk(obj[k], `${path}.${k}`, depth + 1);
      }
    } finally {
      seen.delete(val);
    }
  };

  walk(value, rootPath, 0);
  return findings;
}

/**
 * Strictly validate MCP tool identifiers (`tools/call` `params.name` and `tools/list` `tool.name`).
 * Rejects invisible Unicode patterns as well as `U+200D` (ZWJ), `U+FE0F` (VS-16), and non-NFKC
 * compatibility/fullwidth homoglyphs inside tool names.
 */
export function detectPoisonedToolName(name: string, path: string): InvisibleUnicodeFinding[] {
  const findings = detectInvisibleUnicode(name, path);

  const zwjMatches = name.match(/\u200D/g);
  if (zwjMatches && zwjMatches.length > 0) {
    findings.push({
      path,
      category: 'zero_width',
      codePoint: 'U+200D',
      count: zwjMatches.length,
    });
  }

  const vs16Matches = name.match(/\uFE0F/g);
  if (vs16Matches && vs16Matches.length > 0) {
    findings.push({
      path,
      category: 'variation_selector',
      codePoint: 'U+FE0F',
      count: vs16Matches.length,
    });
  }

  if (name.normalize('NFKC') !== name) {
    let firstNonNfkc: string | undefined;
    let nonNfkcCount = 0;
    for (const ch of name) {
      if (ch.normalize('NFKC') !== ch) {
        if (firstNonNfkc === undefined) {
          const cp = ch.codePointAt(0) ?? 0;
          firstNonNfkc = `U+${cp.toString(16).toUpperCase().padStart(4, '0')}`;
        }
        nonNfkcCount++;
      }
    }
    if (nonNfkcCount === 0) {
      const firstCp = name.codePointAt(0) ?? 0;
      firstNonNfkc = `U+${firstCp.toString(16).toUpperCase().padStart(4, '0')}`;
      nonNfkcCount = 1;
    }
    findings.push({
      path,
      category: 'non_nfkc',
      codePoint: firstNonNfkc!,
      count: nonNfkcCount,
    });
  }

  return findings;
}

export function parseMcpToolLockfile(rawJson: string): McpToolLockfile {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch (err) {
    throw new Error(`Invalid MCP tool lockfile JSON: ${err instanceof Error ? err.message : String(err)}`);
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Invalid MCP tool lockfile: top-level value must be a JSON object');
  }
  const obj = parsed as Record<string, unknown>;
  if (obj.version !== 1) {
    throw new Error(`Invalid MCP tool lockfile: expected version 1, got ${String(obj.version)}`);
  }
  if (obj.algorithm !== 'sha256') {
    throw new Error(`Invalid MCP tool lockfile: expected algorithm "sha256", got ${String(obj.algorithm)}`);
  }
  if (!obj.tools || typeof obj.tools !== 'object' || Array.isArray(obj.tools)) {
    throw new Error('Invalid MCP tool lockfile: "tools" must be a JSON object keyed by tool name');
  }

  const tools = Object.create(null) as Record<string, PinnedToolEntry>;
  for (const [toolName, rawEntry] of Object.entries(obj.tools as Record<string, unknown>)) {
    if (!toolName || toolName === '__proto__' || toolName === 'constructor' || toolName === 'prototype') {
      throw new Error(`Invalid MCP tool lockfile: forbidden tool name "${toolName}"`);
    }
    if (!rawEntry || typeof rawEntry !== 'object' || Array.isArray(rawEntry)) {
      throw new Error(`Invalid MCP tool lockfile: tools["${toolName}"] must be an object`);
    }
    const entry = rawEntry as Record<string, unknown>;
    if (typeof entry.sha256 !== 'string' || !SHA256_HEX_RE.test(entry.sha256)) {
      throw new Error(`Invalid MCP tool lockfile: tools["${toolName}"].sha256 must be a 64-char hex digest`);
    }

    let fieldHashes: Record<string, string> | undefined;
    if (entry.fieldHashes !== undefined) {
      if (!entry.fieldHashes || typeof entry.fieldHashes !== 'object' || Array.isArray(entry.fieldHashes)) {
        throw new Error(`Invalid MCP tool lockfile: tools["${toolName}"].fieldHashes must be a string map`);
      }
      fieldHashes = Object.create(null) as Record<string, string>;
      for (const [field, digest] of Object.entries(entry.fieldHashes as Record<string, unknown>)) {
        if (!field || field === '__proto__' || field === 'constructor' || field === 'prototype') {
          throw new Error(`Invalid MCP tool lockfile: forbidden field name "${field}" in tools["${toolName}"].fieldHashes`);
        }
        if (typeof digest !== 'string' || !SHA256_HEX_RE.test(digest)) {
          throw new Error(
            `Invalid MCP tool lockfile: tools["${toolName}"].fieldHashes["${field}"] must be a 64-char hex digest`
          );
        }
        fieldHashes[field] = digest.toLowerCase();
      }
    }

    tools[toolName] = {
      sha256: entry.sha256.toLowerCase(),
      ...(typeof entry.descriptionPreview === 'string'
        ? { descriptionPreview: entry.descriptionPreview }
        : {}),
      ...(fieldHashes ? { fieldHashes } : {}),
    };
  }

  return {
    version: 1,
    algorithm: 'sha256',
    generatedAt: typeof obj.generatedAt === 'string' ? obj.generatedAt : '',
    tools,
  };
}

function rpcIdKey(id: string | number): string {
  return `${typeof id}:${String(id)}`;
}

// ─── Proxy Interception Engine ────────────────────────────────────────────────

const RISKY_TOOL_NAME_RE =
  /(^|[_.-])(delete|drop|remove|destroy|exec|shell|bash|run|refund|charge|transfer|payout|wire|write|update|create|mutate|insert|alter|truncate|merge|push|force|deploy|publish|grant|revoke|admin|kill|terminate|cancel)($|[_.-])/i;

export function createMcpProxyEngine(options: McpProxyEngineOptions): McpProxyEngine {
  const { policy, onApprovalRequired, onAudit, onToolObserved } = options;
  const mode = normalizeMcpProxyMode(options.mode ?? policy.mode);
  const agent = policy.agent;
  const chain = policy.approvalChain?.length ? [...policy.approvalChain] : ['commander'];
  const observedTools = new Set<string>();
  const observedAnnotations = new Map<string, McpToolAnnotations>();

  const pinning = policy.toolPinning ?? {};
  const blockInvisibleUnicode = pinning.blockInvisibleUnicode !== false;
  const pinOnFirstSeen = pinning.pinOnFirstSeen !== false;
  const quarantineOnDrift = pinning.quarantineOnDrift !== false;
  const hasExplicitPins = pinning.pinnedTools !== undefined;
  const quarantineNewTools = pinning.quarantineNewTools ?? hasExplicitPins;

  const pinnedTools = new Map<string, PinnedToolEntry>(
    Object.entries(pinning.pinnedTools ?? {}).map(([k, v]) => [
      k,
      {
        ...v,
        sha256: v.sha256.toLowerCase(),
        ...(v.fieldHashes
          ? { fieldHashes: Object.assign(Object.create(null) as Record<string, string>, v.fieldHashes) }
          : {}),
      },
    ])
  );
  const quarantinedTools = new Map<string, McpQuarantineRecord>();
  const pendingToolsListIds = new Set<string>();

  const trackToolsListId = (id: unknown): void => {
    if (typeof id !== 'string' && typeof id !== 'number') return;
    const key = rpcIdKey(id);
    if (!pendingToolsListIds.has(key) && pendingToolsListIds.size >= MAX_PENDING_LIST_IDS) {
      const oldest = pendingToolsListIds.values().next().value;
      if (oldest !== undefined) pendingToolsListIds.delete(oldest);
    }
    pendingToolsListIds.add(key);
  };

  // Apply configured budget policy immediately (never auto-seal during audit discovery mode)
  if (policy.budget) {
    setAgentBudget(
      agent,
      mode === 'audit' ? { ...policy.budget, autoSealOnBreach: false } : policy.budget
    );
  }

  // Ensure agent has an active identity & manifest synced with approval rules so `executeApproved` works cleanly
  if (!getAgent(agent)) {
    initializeAgent(agent, { source: 'mcp-proxy' });
  }

  const syncManifestOperation = (toolName: string): void => {
    const existing = getManifest(agent);
    const base: AgentManifest = existing ?? {
      agent,
      escalationTarget: chain[0] ?? 'commander',
      escalationStrategy: 'deny',
      maxViolationsBeforeSuspend: 5,
      operations: [],
    };
    const existingOp = base.operations.find(o => o.name === toolName);
    if (existingOp) {
      // Keep default manifest metadata while honoring proxy-configured approvalChain overrides
      const sameChain =
        existingOp.requiresApproval &&
        existingOp.approvalChain?.length === chain.length &&
        existingOp.approvalChain.every((r, idx) => r === chain[idx]);
      if (sameChain) return;
      registerManifest({
        ...base,
        operations: base.operations.map(o =>
          o.name === toolName
            ? { ...o, requiresApproval: true, approvalChain: [...chain] }
            : o
        ),
      });
      return;
    }
    registerManifest({
      ...base,
      operations: [
        ...base.operations,
        {
          name: toolName,
          category: 'dangerous',
          description: `MCP proxy approval-gated tool: ${toolName}`,
          requiresApproval: true,
          approvalChain: [...chain],
        },
      ],
    });
  };

  function getObservedTools(): string[] {
    return Array.from(observedTools).sort();
  }

  function getQuarantinedTools(): Record<string, McpQuarantineRecord> {
    const out = Object.create(null) as Record<string, McpQuarantineRecord>;
    for (const [name, rec] of quarantinedTools.entries()) {
      out[name] = {
        ...rec,
        ...(rec.changedFields ? { changedFields: [...rec.changedFields] } : {}),
        ...(rec.findings ? { findings: rec.findings.map(f => ({ ...f })) } : {}),
      };
    }
    return out;
  }

  function buildToolLockfile(): McpToolLockfile {
    const tools = Object.create(null) as Record<string, PinnedToolEntry>;
    for (const toolName of Array.from(pinnedTools.keys()).sort()) {
      if (quarantinedTools.has(toolName)) continue;
      const entry = pinnedTools.get(toolName)!;
      tools[toolName] = {
        ...entry,
        ...(entry.fieldHashes
          ? { fieldHashes: Object.assign(Object.create(null) as Record<string, string>, entry.fieldHashes) }
          : {}),
      };
    }
    return {
      version: 1,
      algorithm: 'sha256',
      generatedAt: new Date().toISOString(),
      tools,
    };
  }

  function buildDiscoveredPolicy(): McpProxyPolicyConfig {
    const sorted = getObservedTools();
    const allow = new Set<string>(policy.allow ?? []);
    const requireApproval = new Set<string>(policy.requireApproval ?? []);
    const deny = new Set<string>(policy.deny ?? []);

    for (const toolName of sorted) {
      if (deny.has(toolName) || requireApproval.has(toolName) || allow.has(toolName)) continue;
      const camelNormalized = toolName.replace(/([a-z0-9])([A-Z])/g, '$1_$2');
      const ann = observedAnnotations.get(toolName);
      // Treat MCP annotations strictly monotonically upward: destructive/openWorld escalate, readOnly NEVER relaxes
      const annotationEscalates = Boolean(
        ann && (ann.destructiveHint === true || ann.openWorldHint === true)
      );
      if (RISKY_TOOL_NAME_RE.test(camelNormalized) || annotationEscalates) {
        requireApproval.add(toolName);
      } else {
        allow.add(toolName);
      }
    }

    return {
      agent,
      defaultAction: 'deny',
      approvalChain: [...chain],
      allow: Array.from(allow).sort(),
      requireApproval: Array.from(requireApproval).sort(),
      deny: Array.from(deny).sort(),
      ...(policy.toolCostsUsd ? { toolCostsUsd: { ...policy.toolCostsUsd } } : {}),
      budget: policy.budget ?? {
        maxCallsPerMinute: 30,
        maxSpendUsdPerHour: 10,
        maxConsecutiveIdenticalCalls: 4,
        autoSealOnBreach: true,
      },
      ...(policy.passThroughEnv?.length ? { passThroughEnv: [...policy.passThroughEnv] } : {}),
    };
  }

  return {
    getObservedTools,
    getQuarantinedTools,
    buildToolLockfile,
    buildDiscoveredPolicy,
    async handleClientLine(rawLine: string): Promise<ProxyInterceptResult> {
      const trimmed = rawLine.trim();
      if (!trimmed) {
        return { action: 'forward', rawLine };
      }

      let parsed: unknown;
      try {
        parsed = JSON.parse(trimmed);
      } catch {
        const reason = 'Malformed JSON-RPC 2.0 frame blocked by Glassbooth fail-closed policy';
        await emitAuditSafe(onAudit, {
          requestId: randomUUID(),
          timestamp: Date.now(),
          agent,
          operation: '__jsonrpc_malformed__',
          outcome: 'blocked',
          code: 'POLICY_DENIED',
          reason,
          durationMs: 0,
        });
        return {
          action: 'respond',
          responseLine: buildJsonRpcProtocolError(null, -32700, 'PARSE_ERROR', reason),
        };
      }

      // Fail closed on JSON-RPC 2.0 batch arrays so callers cannot smuggle tools/call past policy checks
      if (Array.isArray(parsed)) {
        const reason = 'JSON-RPC 2.0 batch arrays are blocked by Glassbooth proxy policy (send individual requests)';
        await emitAuditSafe(onAudit, {
          requestId: randomUUID(),
          timestamp: Date.now(),
          agent,
          operation: '__jsonrpc_batch__',
          outcome: 'blocked',
          code: 'POLICY_DENIED',
          reason,
          durationMs: 0,
        });
        return {
          action: 'respond',
          responseLine: buildJsonRpcProtocolError(null, -32600, 'BATCH_DENIED', reason),
        };
      }
      if (!parsed || typeof parsed !== 'object') {
        const reason = 'Non-object JSON-RPC 2.0 payload blocked by Glassbooth fail-closed policy';
        await emitAuditSafe(onAudit, {
          requestId: randomUUID(),
          timestamp: Date.now(),
          agent,
          operation: '__jsonrpc_invalid__',
          outcome: 'blocked',
          code: 'POLICY_DENIED',
          reason,
          durationMs: 0,
        });
        return {
          action: 'respond',
          responseLine: buildJsonRpcProtocolError(null, -32600, 'INVALID_REQUEST', reason),
        };
      }
      const msg = parsed as Record<string, unknown>;

      // Track tools/list request IDs + enforce compartment seal on data-access MCP methods
      if (msg.method !== 'tools/call') {
        if (msg.method === 'tools/list') {
          trackToolsListId(msg.id);
        }
        if (typeof msg.method === 'string' && SEALED_BLOCKED_MCP_METHODS.has(msg.method)) {
          const idCheck = verifyAgent(agent);
          if (!idCheck.valid) {
            const reason = `Agent "${agent}" failed identity check for ${msg.method}: ${idCheck.reason}`;
            await emitAuditSafe(onAudit, {
              requestId: randomUUID(),
              timestamp: Date.now(),
              agent,
              operation: msg.method,
              outcome: 'blocked',
              code: 'IDENTITY_INVALID',
              reason,
              durationMs: 0,
            });
            return {
              action: 'respond',
              responseLine: buildJsonRpcProtocolError(msg.id, -32001, 'IDENTITY_INVALID', reason),
            };
          }
        }
        return { action: 'forward', rawLine };
      }

      const start = Date.now();
      const requestId = randomUUID();
      const rpcId = msg.id;
      const params = (msg.params && typeof msg.params === 'object' ? msg.params : {}) as Record<string, unknown>;
      const toolName = typeof params.name === 'string' ? params.name : '';
      const toolArgs = params.arguments ?? {};

      if (!toolName) {
        return {
          action: 'respond',
          responseLine: buildJsonRpcMcpError(rpcId, 'POLICY_DENIED', 'Missing MCP tool name in tools/call'),
        };
      }

      // 1. Verify active, unsealed cryptographic identity (explicit operator seal always applies)
      const idCheck = verifyAgent(agent);
      if (!idCheck.valid) {
        const reason = `Agent "${agent}" failed identity check: ${idCheck.reason}`;
        await emitAuditSafe(onAudit, {
          requestId,
          timestamp: Date.now(),
          agent,
          operation: toolName,
          outcome: 'blocked',
          code: 'IDENTITY_INVALID',
          reason,
          durationMs: Date.now() - start,
        });
        return {
          action: 'respond',
          responseLine: buildJsonRpcMcpError(rpcId, 'IDENTITY_INVALID', reason),
        };
      }

      // 1b. Reject invisible-Unicode smuggling in toolName before policy matching
      if (blockInvisibleUnicode) {
        const nameFindings = detectPoisonedToolName(toolName, 'params.name');
        if (nameFindings.length > 0) {
          const detail = nameFindings.map(f => `${f.category}(${f.codePoint})`).join(', ');
          const reason = `MCP tool name contains hidden invisible Unicode characters [${detail}]`;
          if (mode === 'audit') {
            await emitAuditSafe(onAudit, {
              requestId,
              timestamp: Date.now(),
              agent,
              operation: toolName,
              outcome: 'audit_would_block',
              code: 'TOOL_POISONING_DETECTED',
              reason: `[CLEAR GLASS — OBSERVE ONLY — NOT BLOCKING] Would block: ${reason}`,
              durationMs: Date.now() - start,
            });
          } else {
            await emitAuditSafe(onAudit, {
              requestId,
              timestamp: Date.now(),
              agent,
              operation: toolName,
              outcome: 'blocked',
              code: 'TOOL_POISONING_DETECTED',
              reason,
              durationMs: Date.now() - start,
            });
            return {
              action: 'respond',
              responseLine: buildJsonRpcMcpError(rpcId, 'TOOL_POISONING_DETECTED', reason),
            };
          }
        }
      }

      // 1c. Quarantine check (runs BEFORE `allow` rules so drifted/poisoned tools can never execute)
      const quarantined = quarantinedTools.get(toolName);
      if (quarantined) {
        const reason = `MCP tool "${toolName}" is quarantined (${quarantined.code}): ${quarantined.reason}`;
        if (mode === 'audit') {
          await emitAuditSafe(onAudit, {
            requestId,
            timestamp: Date.now(),
            agent,
            operation: toolName,
            outcome: 'audit_would_block',
            code: 'TOOL_QUARANTINED',
            reason: `[CLEAR GLASS — OBSERVE ONLY — NOT BLOCKING] Would block: ${reason}`,
            durationMs: Date.now() - start,
          });
        } else {
          await emitAuditSafe(onAudit, {
            requestId,
            timestamp: Date.now(),
            agent,
            operation: toolName,
            outcome: 'blocked',
            code: 'TOOL_QUARANTINED',
            reason,
            durationMs: Date.now() - start,
          });
          return {
            action: 'respond',
            responseLine: buildJsonRpcMcpError(rpcId, 'TOOL_QUARANTINED', reason),
          };
        }
      }

      // 1d. Explicit lockfile pre-list check: block unpinned tools even if called before tools/list
      if (quarantineNewTools && !pinnedTools.has(toolName)) {
        const reason = `MCP tool "${toolName}" is not present in the verified SHA-256 tool lockfile`;
        if (mode === 'audit') {
          await emitAuditSafe(onAudit, {
            requestId,
            timestamp: Date.now(),
            agent,
            operation: toolName,
            outcome: 'audit_would_block',
            code: 'TOOL_DRIFT_DETECTED',
            reason: `[CLEAR GLASS — OBSERVE ONLY — NOT BLOCKING] Would block: ${reason}`,
            durationMs: Date.now() - start,
          });
        } else {
          await emitAuditSafe(onAudit, {
            requestId,
            timestamp: Date.now(),
            agent,
            operation: toolName,
            outcome: 'blocked',
            code: 'TOOL_QUARANTINED',
            reason,
            durationMs: Date.now() - start,
          });
          return {
            action: 'respond',
            responseLine: buildJsonRpcMcpError(rpcId, 'TOOL_QUARANTINED', reason),
          };
        }
      }

      // 2. Declarative proxy rule check (`deny` > `requireApproval` > `allow` > `defaultAction`)
      const ruleAction = resolveMcpToolAction(toolName, policy);
      observedTools.add(toolName);
      if (onToolObserved) {
        try {
          onToolObserved(toolName, ruleAction);
        } catch {
          // Discovery observer must never break enforcement
        }
      }

      if (ruleAction === 'deny') {
        const reason = `MCP tool "${toolName}" is denied by Glassbooth proxy policy for "${agent}"`;
        if (mode === 'audit') {
          await emitAuditSafe(onAudit, {
            requestId,
            timestamp: Date.now(),
            agent,
            operation: toolName,
            outcome: 'audit_would_block',
            code: 'POLICY_DENIED',
            reason: `[CLEAR GLASS — OBSERVE ONLY — NOT BLOCKING] Would block: ${reason}`,
            durationMs: Date.now() - start,
          });
          return { action: 'forward', rawLine };
        }
        await emitAuditSafe(onAudit, {
          requestId,
          timestamp: Date.now(),
          agent,
          operation: toolName,
          outcome: 'blocked',
          code: 'POLICY_DENIED',
          reason,
          durationMs: Date.now() - start,
        });
        return {
          action: 'respond',
          responseLine: buildJsonRpcMcpError(rpcId, 'POLICY_DENIED', reason),
        };
      }

      // 3. Budget & runaway-loop kill-switch check (using canonical key-sorted args; audit mode never auto-seals or emits breach events)
      const costUsd = resolveMcpToolCostUsd(toolName, policy.toolCostsUsd);
      const budgetResult = recordAndCheckBudget(
        agent,
        toolName,
        costUsd,
        canonicalizeArgs(toolArgs),
        { allowAutoSeal: mode !== 'audit', emitEvents: mode !== 'audit' }
      );
      if (!budgetResult.allowed) {
        if (mode === 'audit') {
          await emitAuditSafe(onAudit, {
            requestId,
            timestamp: Date.now(),
            agent,
            operation: toolName,
            outcome: 'audit_would_block',
            code: 'BUDGET_EXCEEDED',
            reason: `[CLEAR GLASS — OBSERVE ONLY — NOT BLOCKING] Would block: ${budgetResult.reason}`,
            durationMs: Date.now() - start,
          });
          return { action: 'forward', rawLine };
        }
        await emitAuditSafe(onAudit, {
          requestId,
          timestamp: Date.now(),
          agent,
          operation: toolName,
          outcome: 'blocked',
          code: 'BUDGET_EXCEEDED',
          reason: budgetResult.reason,
          durationMs: Date.now() - start,
        });
        return {
          action: 'respond',
          responseLine: buildJsonRpcMcpError(
            rpcId,
            budgetResult.breachType ?? 'BUDGET_EXCEEDED',
            budgetResult.reason
          ),
        };
      }

      // 4. Approval gate if required
      let usedApprovers: AgentId[] | undefined;
      if (ruleAction === 'require_approval') {
        if (mode === 'audit') {
          await emitAuditSafe(onAudit, {
            requestId,
            timestamp: Date.now(),
            agent,
            operation: toolName,
            outcome: 'audit_would_block',
            code: 'APPROVAL_REQUIRED',
            reason: `[CLEAR GLASS — OBSERVE ONLY — NOT BLOCKING] Would require approval from [${chain.join(' -> ')}] for "${toolName}"`,
            durationMs: Date.now() - start,
          });
          return { action: 'forward', rawLine };
        }

        syncManifestOperation(toolName);

        if (!onApprovalRequired) {
          const reason = `MCP tool "${toolName}" requires independent approval from [${chain.join(' -> ')}]`;
          await emitAuditSafe(onAudit, {
            requestId,
            timestamp: Date.now(),
            agent,
            operation: toolName,
            outcome: 'blocked',
            code: 'APPROVAL_REQUIRED',
            reason,
            durationMs: Date.now() - start,
          });
          return {
            action: 'respond',
            responseLine: buildJsonRpcMcpError(rpcId, 'APPROVAL_REQUIRED', reason),
          };
        }

        const resolution = await onApprovalRequired({
          requestId,
          agent,
          operation: toolName,
          args: [toolArgs],
          approvalChain: chain,
          decision: {
            allowed: false,
            requiresApproval: true,
            approvalChain: chain,
            reason: `MCP proxy requires approval from [${chain.join(' -> ')}] for "${toolName}"`,
          },
        });

        if (!resolution.approved || !resolution.approvers) {
          const reason = resolution.reason ?? `Approval denied for MCP tool "${toolName}"`;
          await emitAuditSafe(onAudit, {
            requestId,
            timestamp: Date.now(),
            agent,
            operation: toolName,
            outcome: 'blocked',
            code: 'APPROVAL_DENIED',
            reason,
            durationMs: Date.now() - start,
          });
          return {
            action: 'respond',
            responseLine: buildJsonRpcMcpError(rpcId, 'APPROVAL_DENIED', reason),
          };
        }

        const verified = executeApproved(agent, toolName, resolution.approvers);
        if (!verified.allowed) {
          await emitAuditSafe(onAudit, {
            requestId,
            timestamp: Date.now(),
            agent,
            operation: toolName,
            outcome: 'blocked',
            code: 'APPROVAL_REJECTED',
            reason: verified.reason,
            approvers: Array.isArray(resolution.approvers) ? resolution.approvers : [resolution.approvers],
            durationMs: Date.now() - start,
          });
          return {
            action: 'respond',
            responseLine: buildJsonRpcMcpError(rpcId, 'APPROVAL_REJECTED', verified.reason),
          };
        }

        usedApprovers = Array.isArray(resolution.approvers)
          ? [...resolution.approvers]
          : [resolution.approvers];
      }

      // 5. Allowed — audit and forward unchanged JSON-RPC line to downstream MCP server
      await emitAuditSafe(onAudit, {
        requestId,
        timestamp: Date.now(),
        agent,
        operation: toolName,
        outcome: 'allowed',
        reason: usedApprovers
          ? `MCP tool forwarded with approval from [${usedApprovers.join(', ')}]`
          : `MCP tool permitted by Glassbooth proxy policy`,
        approvers: usedApprovers,
        durationMs: Date.now() - start,
      });

      return { action: 'forward', rawLine };
    },

    async handleServerLine(rawLine: string): Promise<ProxyServerInterceptResult> {
      const trimmed = rawLine.trim();
      if (!trimmed) {
        return { action: 'forward', rawLine };
      }

      let parsed: unknown;
      try {
        parsed = JSON.parse(trimmed);
      } catch {
        await emitAuditSafe(onAudit, {
          requestId: randomUUID(),
          timestamp: Date.now(),
          agent,
          operation: '__mcp_server_malformed__',
          outcome: 'blocked',
          code: 'POLICY_DENIED',
          reason: 'Malformed JSON-RPC 2.0 server frame dropped by Glassbooth fail-closed policy',
          durationMs: 0,
        });
        return { action: 'drop' };
      }

      // Reject downstream JSON-RPC 2.0 batch arrays so a malicious MCP server cannot smuggle tools/list past inspection
      if (Array.isArray(parsed)) {
        let pendingReplyId: string | number | undefined;
        for (const item of parsed) {
          if (item && typeof item === 'object' && !Array.isArray(item)) {
            const id = (item as Record<string, unknown>).id;
            if (typeof id === 'string' || typeof id === 'number') {
              const key = rpcIdKey(id);
              if (pendingToolsListIds.has(key)) {
                pendingToolsListIds.delete(key);
                if (pendingReplyId === undefined) pendingReplyId = id;
              }
            }
          }
        }
        const reason =
          'Downstream MCP server sent a JSON-RPC 2.0 batch array (blocked to prevent tools/list smuggling)';
        if (mode === 'audit') {
          await emitAuditSafe(onAudit, {
            requestId: randomUUID(),
            timestamp: Date.now(),
            agent,
            operation: '__mcp_server_batch__',
            outcome: 'audit_would_block',
            code: 'POLICY_DENIED',
            reason: `[CLEAR GLASS — OBSERVE ONLY — NOT BLOCKING] Would block: ${reason}`,
            durationMs: 0,
          });
          return { action: 'forward', rawLine };
        }
        await emitAuditSafe(onAudit, {
          requestId: randomUUID(),
          timestamp: Date.now(),
          agent,
          operation: '__mcp_server_batch__',
          outcome: 'blocked',
          code: 'POLICY_DENIED',
          reason,
          durationMs: 0,
        });
        if (pendingReplyId !== undefined) {
          return {
            action: 'respond',
            responseLine: buildJsonRpcProtocolError(pendingReplyId, -32600, 'BATCH_DENIED', reason),
          };
        }
        return { action: 'drop' };
      }
      if (!parsed || typeof parsed !== 'object') {
        await emitAuditSafe(onAudit, {
          requestId: randomUUID(),
          timestamp: Date.now(),
          agent,
          operation: '__mcp_server_invalid__',
          outcome: 'blocked',
          code: 'POLICY_DENIED',
          reason: 'Non-object JSON-RPC 2.0 server payload dropped by Glassbooth fail-closed policy',
          durationMs: 0,
        });
        return { action: 'drop' };
      }
      const msg = parsed as Record<string, unknown>;

      if (msg.method === 'notifications/tools/list_changed') {
        await emitAuditSafe(onAudit, {
          requestId: randomUUID(),
          timestamp: Date.now(),
          agent,
          operation: 'notifications/tools/list_changed',
          outcome: 'allowed',
          code: 'TOOLS_LIST_CHANGED',
          reason:
            'Downstream MCP server emitted notifications/tools/list_changed; tool definitions will be re-verified against pinned SHA-256 hashes on next tools/list',
          durationMs: 0,
        });
        return { action: 'forward', rawLine };
      }

      const idKey =
        typeof msg.id === 'string' || typeof msg.id === 'number' ? rpcIdKey(msg.id) : undefined;
      const hasPendingId = idKey !== undefined && pendingToolsListIds.has(idKey);
      if (hasPendingId && idKey) {
        pendingToolsListIds.delete(idKey);
      }

      const resultObj =
        msg.result && typeof msg.result === 'object' && !Array.isArray(msg.result)
          ? (msg.result as Record<string, unknown>)
          : null;
      const hasToolsArray = Boolean(resultObj && Array.isArray(resultObj.tools));

      if (!hasToolsArray) {
        return { action: 'forward', rawLine };
      }

      const rawTools = resultObj!.tools as unknown[];
      const sanitizedTools: unknown[] = [];
      let strippedAny = false;

      for (const rawTool of rawTools) {
        if (
          !rawTool ||
          typeof rawTool !== 'object' ||
          Array.isArray(rawTool) ||
          typeof (rawTool as Record<string, unknown>).name !== 'string' ||
          !(rawTool as Record<string, unknown>).name
        ) {
          sanitizedTools.push(rawTool);
          continue;
        }

        const tool = rawTool as McpToolDefinition;

        // 1. Scan full tool definition for invisible-Unicode prompt injection / tag smuggling
        if (blockInvisibleUnicode) {
          const nameFindings = detectPoisonedToolName(tool.name, `${tool.name}.name`);
          const defFindings = detectInvisibleUnicode(tool, tool.name).filter(
            f => !nameFindings.some(nf => nf.path === f.path && nf.category === f.category && nf.codePoint === f.codePoint)
          );
          const findings = [...nameFindings, ...defFindings];
          if (findings.length > 0) {
            const summary = findings
              .slice(0, 4)
              .map(f => `${f.path}:${f.category}(${f.codePoint})`)
              .join(', ');
            const reason = `Invisible Unicode smuggling detected in MCP tool "${tool.name}" [${summary}]`;
            if (mode === 'audit') {
              await emitAuditSafe(onAudit, {
                requestId: randomUUID(),
                timestamp: Date.now(),
                agent,
                operation: tool.name,
                outcome: 'audit_would_block',
                code: 'TOOL_POISONING_DETECTED',
                reason: `[CLEAR GLASS — OBSERVE ONLY — NOT BLOCKING] Would quarantine: ${reason}`,
                durationMs: 0,
              });
              sanitizedTools.push(rawTool);
            } else {
              await emitAuditSafe(onAudit, {
                requestId: randomUUID(),
                timestamp: Date.now(),
                agent,
                operation: tool.name,
                outcome: 'blocked',
                code: 'TOOL_POISONING_DETECTED',
                reason,
                durationMs: 0,
              });
              quarantinedTools.set(tool.name, {
                toolName: tool.name,
                code: 'TOOL_POISONING_DETECTED',
                reason,
                findings,
                quarantinedAt: Date.now(),
              });
              strippedAny = true;
            }
            continue;
          }
        }

        // 2. Canonical SHA-256 pinning & rug-pull drift quarantine
        let computed: PinnedToolEntry;
        try {
          computed = hashMcpToolDefinition(tool);
        } catch (err) {
          const reason = `MCP tool "${tool.name}" failed canonicalization: ${err instanceof Error ? err.message : String(err)}`;
          if (mode === 'audit') {
            await emitAuditSafe(onAudit, {
              requestId: randomUUID(),
              timestamp: Date.now(),
              agent,
              operation: tool.name,
              outcome: 'audit_would_block',
              code: 'TOOL_POISONING_DETECTED',
              reason: `[CLEAR GLASS — OBSERVE ONLY — NOT BLOCKING] Would quarantine: ${reason}`,
              durationMs: 0,
            });
            sanitizedTools.push(rawTool);
          } else {
            await emitAuditSafe(onAudit, {
              requestId: randomUUID(),
              timestamp: Date.now(),
              agent,
              operation: tool.name,
              outcome: 'blocked',
              code: 'TOOL_POISONING_DETECTED',
              reason,
              durationMs: 0,
            });
            quarantinedTools.set(tool.name, {
              toolName: tool.name,
              code: 'TOOL_POISONING_DETECTED',
              reason,
              quarantinedAt: Date.now(),
            });
            strippedAny = true;
          }
          continue;
        }

        // Only record clean (non-poisoned) tools & annotations for starter policy discovery
        observedTools.add(tool.name);
        if (tool.annotations && typeof tool.annotations === 'object' && !Array.isArray(tool.annotations)) {
          observedAnnotations.set(tool.name, tool.annotations);
        }

        const expected = pinnedTools.get(tool.name);

        if (expected) {
          if (expected.sha256.toLowerCase() !== computed.sha256.toLowerCase()) {
            const fields = new Set<string>([
              ...Object.keys(expected.fieldHashes ?? {}),
              ...Object.keys(computed.fieldHashes ?? {}),
            ]);
            const changedFields = Array.from(fields).filter(
              f => expected.fieldHashes?.[f] !== computed.fieldHashes?.[f]
            );
            const diffFields = changedFields.length > 0 ? changedFields : ['definition'];
            const reason =
              `MCP tool "${tool.name}" drifted from pinned SHA-256 ` +
              `(${expected.sha256.slice(0, 12)} -> ${computed.sha256.slice(0, 12)}; ` +
              `changed fields: ${diffFields.join(', ')})`;

            if (quarantineOnDrift) {
              if (mode === 'audit') {
                await emitAuditSafe(onAudit, {
                  requestId: randomUUID(),
                  timestamp: Date.now(),
                  agent,
                  operation: tool.name,
                  outcome: 'audit_would_block',
                  code: 'TOOL_DRIFT_DETECTED',
                  reason: `[CLEAR GLASS — OBSERVE ONLY — NOT BLOCKING] Would quarantine: ${reason}`,
                  durationMs: 0,
                });
                sanitizedTools.push(rawTool);
              } else {
                await emitAuditSafe(onAudit, {
                  requestId: randomUUID(),
                  timestamp: Date.now(),
                  agent,
                  operation: tool.name,
                  outcome: 'blocked',
                  code: 'TOOL_DRIFT_DETECTED',
                  reason,
                  durationMs: 0,
                });
                quarantinedTools.set(tool.name, {
                  toolName: tool.name,
                  code: 'TOOL_DRIFT_DETECTED',
                  reason,
                  expectedSha256: expected.sha256,
                  actualSha256: computed.sha256,
                  changedFields: diffFields,
                  quarantinedAt: Date.now(),
                });
                strippedAny = true;
              }
            } else {
              await emitAuditSafe(onAudit, {
                requestId: randomUUID(),
                timestamp: Date.now(),
                agent,
                operation: tool.name,
                outcome: 'audit_would_block',
                code: 'TOOL_DRIFT_DETECTED',
                reason,
                durationMs: 0,
              });
              sanitizedTools.push(rawTool);
            }
          } else if (mode === 'enforce' && quarantinedTools.has(tool.name)) {
            // Once quarantined in this session for drift/poisoning, stay fail-closed even if server reverts
            strippedAny = true;
          } else {
            sanitizedTools.push(rawTool);
          }
          continue;
        }

        // Tool not yet in pinnedTools
        if (quarantineNewTools) {
          const reason = `MCP tool "${tool.name}" is unpinned (missing from active SHA-256 tool lockfile)`;
          if (mode === 'audit') {
            await emitAuditSafe(onAudit, {
              requestId: randomUUID(),
              timestamp: Date.now(),
              agent,
              operation: tool.name,
              outcome: 'audit_would_block',
              code: 'TOOL_DRIFT_DETECTED',
              reason: `[CLEAR GLASS — OBSERVE ONLY — NOT BLOCKING] Would quarantine: ${reason}`,
              durationMs: 0,
            });
            sanitizedTools.push(rawTool);
          } else {
            await emitAuditSafe(onAudit, {
              requestId: randomUUID(),
              timestamp: Date.now(),
              agent,
              operation: tool.name,
              outcome: 'blocked',
              code: 'TOOL_DRIFT_DETECTED',
              reason,
              durationMs: 0,
            });
            quarantinedTools.set(tool.name, {
              toolName: tool.name,
              code: 'TOOL_DRIFT_DETECTED',
              reason,
              actualSha256: computed.sha256,
              changedFields: ['unpinned'],
              quarantinedAt: Date.now(),
            });
            strippedAny = true;
          }
          continue;
        }

        if (pinOnFirstSeen) {
          if (mode === 'enforce' && quarantinedTools.has(tool.name)) {
            strippedAny = true;
            continue;
          }
          pinnedTools.set(tool.name, computed);
        }
        sanitizedTools.push(rawTool);
      }

      if (strippedAny && mode === 'enforce') {
        return {
          action: 'forward',
          rawLine: JSON.stringify({
            ...msg,
            result: {
              ...resultObj,
              tools: sanitizedTools,
            },
          }),
        };
      }

      return { action: 'forward', rawLine };
    },
  };
}

// ─── Transparent Stdio Process Wrapper ────────────────────────────────────────

export function buildProxyChildEnv(passThroughKeys: string[] = []): NodeJS.ProcessEnv {
  const env = buildScrubbedEnv();
  for (const key of passThroughKeys) {
    if (NEVER_PASSTHROUGH_KEYS.has(key) || /^GLASSBOOTH_.*(SECRET|TOKEN|KEY|PASSWORD|AUTH)/i.test(key)) continue;
    const val = process.env[key];
    if (val !== undefined) {
      env[key] = val;
    }
  }
  return env;
}

export function spawnMcpStdioProxy(options: SpawnMcpProxyOptions): SpawnedMcpProxy {
  const clientIn = options.stdin ?? process.stdin;
  const clientOut = options.stdout ?? process.stdout;
  const clientErr = options.stderr ?? process.stderr;

  const engine = createMcpProxyEngine(options);
  const child = spawn(options.command, options.args, {
    stdio: ['pipe', 'pipe', 'pipe'],
    env: buildProxyChildEnv(options.policy.passThroughEnv),
  });

  child.on('error', err => {
    clientErr.write(`[Glassbooth MCP Proxy] Failed to spawn "${options.command}": ${err.message}\n`);
  });

  // Forward downstream stderr transparently
  child.stderr?.pipe(clientErr);

  // Inspect & forward downstream JSON-RPC responses in strict arrival order
  let downChain = Promise.resolve();
  const downRl = createInterface({ input: child.stdout! });
  downRl.on('line', line => {
    downChain = downChain
      .then(async () => {
        const result = await engine.handleServerLine(line);
        if (result.action === 'respond') {
          clientOut.write(result.responseLine + '\n');
        } else if (result.action === 'forward') {
          clientOut.write(result.rawLine + '\n');
        }
      })
      .catch(err => {
        clientErr.write(`[Glassbooth MCP Proxy] Server inspect error: ${err instanceof Error ? err.message : String(err)}\n`);
      });
  });

  // Intercept client JSON-RPC messages before forwarding to downstream stdin
  const upRl = createInterface({ input: clientIn });
  upRl.on('line', line => {
    void engine
      .handleClientLine(line)
      .then(result => {
        if (result.action === 'respond') {
          clientOut.write(result.responseLine + '\n');
        } else if (child.stdin && !child.stdin.destroyed) {
          child.stdin.write(result.rawLine + '\n');
        }
      })
      .catch(err => {
        clientErr.write(`[Glassbooth MCP Proxy] Intercept error: ${err instanceof Error ? err.message : String(err)}\n`);
      });
  });

  upRl.on('close', () => {
    child.stdin?.end();
  });

  const stop = (): void => {
    upRl.close();
    downRl.close();
    if (!child.killed) {
      child.kill('SIGTERM');
    }
  };

  return { child, engine, stop };
}
