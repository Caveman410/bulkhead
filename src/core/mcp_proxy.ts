/**
 * BULKHEAD Transparent MCP Stdio Proxy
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
 *     (e.g., BULKHEAD Pro Control Deck + Slack/Discord) and verify full independent chain
 *  5. Return compliant MCP JSON-RPC error payload on block; forward to downstream only if permitted
 *  6. Spawn downstream MCP server with scrubbed environment (`BULKHEAD_SECRET` never leaked)
 */

import { spawn, type ChildProcess } from 'node:child_process';
import { randomUUID } from 'node:crypto';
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
export type McpProxyMode = 'enforce' | 'audit';

export interface McpProxyPolicyConfig {
  /** BULKHEAD agent compartment ID represented by this MCP client session. */
  agent: AgentId;
  /**
   * Enforcement mode:
   * - `'enforce'` (default): blocks denied/unapproved/over-budget calls and auto-seals on breach.
   * - `'audit'`: shadow discovery mode — never blocks policy/budget/approval rules and never auto-seals;
   *   logs `audit_would_block` events and records observed tool names for starter policy generation.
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
   * server (e.g., `["DATABASE_URL"]`). `BULKHEAD_SECRET`, `BULKHEAD_APPROVAL_SECRET`,
   * and `BULKHEAD_ADMIN_TOKEN` are ALWAYS stripped even if listed.
   */
  passThroughEnv?: string[];
}

export interface McpProxyEngineOptions {
  policy: McpProxyPolicyConfig;
  /** Optional override for `policy.mode` (`'enforce'` or `'audit'`). */
  mode?: McpProxyMode;
  onApprovalRequired?: (context: ApprovalRequestContext) => Promise<ApprovalResolution>;
  onAudit?: (event: GuardAuditEvent) => void | Promise<void>;
  /** Optional callback invoked whenever a `tools/call` tool name is observed. */
  onToolObserved?: (toolName: string, action: McpRuleAction) => void;
}

export type ProxyInterceptResult =
  | { action: 'forward'; rawLine: string }
  | { action: 'respond'; responseLine: string };

export interface McpProxyEngine {
  handleClientLine(rawLine: string): Promise<ProxyInterceptResult>;
  getObservedTools(): string[];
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
  'BULKHEAD_SECRET',
  'BULKHEAD_APPROVAL_SECRET',
  'BULKHEAD_ADMIN_TOKEN',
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
          text: `[BULKHEAD:${code}] ${message}`,
        },
      ],
    },
  });
}

function buildJsonRpcProtocolError(id: unknown, rpcCode: number, bulkheadCode: string, message: string): string {
  return JSON.stringify({
    jsonrpc: '2.0',
    id: id ?? null,
    error: {
      code: rpcCode,
      message: `[BULKHEAD:${bulkheadCode}] ${message}`,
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

// ─── Proxy Interception Engine ────────────────────────────────────────────────

const RISKY_TOOL_NAME_RE =
  /(^|[_.-])(delete|drop|remove|destroy|exec|shell|bash|run|refund|charge|transfer|payout|wire|write|update|create|mutate|insert|alter|truncate|merge|push|force|deploy|publish|grant|revoke|admin|kill|terminate|cancel)($|[_.-])/i;

export function createMcpProxyEngine(options: McpProxyEngineOptions): McpProxyEngine {
  const { policy, onApprovalRequired, onAudit, onToolObserved } = options;
  const mode: McpProxyMode = options.mode ?? policy.mode ?? 'enforce';
  const agent = policy.agent;
  const chain = policy.approvalChain?.length ? [...policy.approvalChain] : ['commander'];
  const observedTools = new Set<string>();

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

  function buildDiscoveredPolicy(): McpProxyPolicyConfig {
    const sorted = getObservedTools();
    const allow = new Set<string>(policy.allow ?? []);
    const requireApproval = new Set<string>(policy.requireApproval ?? []);
    const deny = new Set<string>(policy.deny ?? []);

    for (const toolName of sorted) {
      if (deny.has(toolName) || requireApproval.has(toolName) || allow.has(toolName)) continue;
      const camelNormalized = toolName.replace(/([a-z0-9])([A-Z])/g, '$1_$2');
      if (RISKY_TOOL_NAME_RE.test(camelNormalized)) {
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
    buildDiscoveredPolicy,
    async handleClientLine(rawLine: string): Promise<ProxyInterceptResult> {
      const trimmed = rawLine.trim();
      if (!trimmed) {
        return { action: 'forward', rawLine };
      }

      let msg: Record<string, unknown>;
      try {
        const parsed = JSON.parse(trimmed);
        // Fail closed on JSON-RPC 2.0 batch arrays so callers cannot smuggle tools/call past policy checks
        if (Array.isArray(parsed)) {
          const reason = 'JSON-RPC 2.0 batch arrays are blocked by BULKHEAD proxy policy (send individual requests)';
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
          return { action: 'forward', rawLine };
        }
        msg = parsed as Record<string, unknown>;
      } catch {
        // Malformed line — pass through to downstream JSON-RPC error handler
        return { action: 'forward', rawLine };
      }

      // Enforce compartment seal on data-access MCP methods even outside tools/call
      if (msg.method !== 'tools/call') {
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
        const reason = `MCP tool "${toolName}" is denied by BULKHEAD proxy policy for "${agent}"`;
        if (mode === 'audit') {
          await emitAuditSafe(onAudit, {
            requestId,
            timestamp: Date.now(),
            agent,
            operation: toolName,
            outcome: 'audit_would_block',
            code: 'POLICY_DENIED',
            reason: `[AUDIT MODE] Would block: ${reason}`,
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
            reason: `[AUDIT MODE] Would block: ${budgetResult.reason}`,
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
            reason: `[AUDIT MODE] Would require approval from [${chain.join(' -> ')}] for "${toolName}"`,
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
          : `MCP tool permitted by BULKHEAD proxy policy`,
        approvers: usedApprovers,
        durationMs: Date.now() - start,
      });

      return { action: 'forward', rawLine };
    },
  };
}

// ─── Transparent Stdio Process Wrapper ────────────────────────────────────────

export function buildProxyChildEnv(passThroughKeys: string[] = []): NodeJS.ProcessEnv {
  const env = buildScrubbedEnv();
  for (const key of passThroughKeys) {
    if (NEVER_PASSTHROUGH_KEYS.has(key)) continue;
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
    clientErr.write(`[BULKHEAD MCP Proxy] Failed to spawn "${options.command}": ${err.message}\n`);
  });

  // Forward downstream stderr transparently
  child.stderr?.pipe(clientErr);

  // Forward downstream JSON-RPC responses transparently back to client stdout
  const downRl = createInterface({ input: child.stdout! });
  downRl.on('line', line => {
    clientOut.write(line + '\n');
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
        clientErr.write(`[BULKHEAD MCP Proxy] Intercept error: ${err instanceof Error ? err.message : String(err)}\n`);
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
