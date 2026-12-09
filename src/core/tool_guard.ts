/**
 * Glassbooth Drop-In Tool Guard — Framework-Agnostic Containment Wrapper
 *
 * Wraps any existing tool handler (MCP server tool, OpenAI function call,
 * Anthropic tool use, Vercel AI SDK `execute`, or custom async function)
 * with deterministic Glassbooth enforcement:
 *  1. Cryptographic identity verification (`verifyAgent`)
 *  2. Hierarchical RBAC permission check (`hasPermission`)
 *  3. Capability manifest policy check (`enforcePolicy`)
 *  4. Optional async human-in-the-loop / multi-approver hook (`onApprovalRequired`)
 *     verified through `executeApproved()` (no self-approval, full chain, cooldowns)
 *  5. Structured audit hook (`onAudit`) for persistence and observability
 */

import { randomUUID } from 'node:crypto';
import type { AgentId } from './agent_identity.js';
import { verifyAgent } from './agent_identity.js';
import type { PermissionScope } from './agent_roles.js';
import { hasPermission } from './agent_roles.js';
import type { PolicyDecision } from './agent_manifest.js';
import { enforcePolicy, evaluatePolicyDryRun, executeApproved } from './agent_manifest.js';
import { canonicalizeArgs, recordAndCheckBudget } from './budget_guard.js';

// ─── Types ────────────────────────────────────────────────────────────────────

export type GuardBlockCode =
  | 'IDENTITY_INVALID'
  | 'PERMISSION_DENIED'
  | 'POLICY_DENIED'
  | 'BUDGET_EXCEEDED'
  | 'APPROVAL_REQUIRED'
  | 'APPROVAL_DENIED'
  | 'APPROVAL_REJECTED'
  | 'TOOL_POISONING_DETECTED'
  | 'TOOL_DRIFT_DETECTED'
  | 'TOOL_QUARANTINED'
  | 'TOOLS_LIST_CHANGED';

export class GlassboothBlockedError extends Error {
  readonly code: GuardBlockCode;
  readonly agent: AgentId;
  readonly operation: string;
  readonly requiresApproval: boolean;
  readonly approvalChain: AgentId[];
  readonly decision?: PolicyDecision;

  constructor(params: {
    code: GuardBlockCode;
    agent: AgentId;
    operation: string;
    message: string;
    requiresApproval?: boolean;
    approvalChain?: AgentId[];
    decision?: PolicyDecision;
  }) {
    super(params.message);
    this.name = 'GlassboothBlockedError';
    this.code = params.code;
    this.agent = params.agent;
    this.operation = params.operation;
    this.requiresApproval = params.requiresApproval ?? false;
    this.approvalChain = params.approvalChain ?? [];
    this.decision = params.decision;
  }
}

export interface ApprovalRequestContext {
  requestId: string;
  agent: AgentId;
  operation: string;
  args: unknown[];
  approvalChain: AgentId[];
  decision: PolicyDecision;
}

export interface ApprovalResolution {
  approved: boolean;
  approvers?: AgentId | AgentId[];
  reason?: string;
}

export interface GuardAuditEvent {
  requestId: string;
  timestamp: number;
  agent: AgentId;
  operation: string;
  outcome: 'allowed' | 'blocked' | 'error' | 'audit_would_block';
  code?: GuardBlockCode;
  reason: string;
  approvers?: AgentId[];
  durationMs: number;
}

export interface AgentGuardOptions {
  agent: AgentId;
  /**
   * Optional async bridge called when an operation requires approval.
   * Return `{ approved: true, approvers: ['ops', 'commander'] }` once
   * human or multi-agent sign-off completes; Glassbooth still verifies the
   * full independent approval chain, cooldowns, and rate limits via `executeApproved()`.
   */
  onApprovalRequired?: (context: ApprovalRequestContext) => Promise<ApprovalResolution>;
  /** Optional observer for persistent audit logging or telemetry. */
  onAudit?: (event: GuardAuditEvent) => void | Promise<void>;
}

export interface WrapOperationOptions {
  requiredPermissions?: PermissionScope[];
  approvedBy?: AgentId | AgentId[];
  /** Optional estimated USD cost per invocation fed into `recordAndCheckBudget()`. */
  estimatedCostUsd?: number;
  /**
   * Optional projector selecting which invocation arguments participate in loop
   * fingerprinting and approval payload previews (e.g., ignoring Vercel AI SDK's
   * per-call `{ toolCallId, messages, abortSignal }` second parameter).
   */
  fingerprintArgs?: (...args: unknown[]) => unknown[];
}

export interface McpToolResponse {
  content: Array<{ type: 'text'; text: string }>;
  isError?: boolean;
}

/**
 * Structural shape matching Vercel AI SDK tool definitions across v3/v4 (`parameters`)
 * and v5/v6/v7 (`inputSchema`, `title`, `strict`, `needsApproval`, `toolApproval`),
 * without adding any runtime dependency.
 */
export interface AiSdkToolLike<TInput = any, TResult = any> {
  title?: string;
  description?: string;
  inputSchema?: unknown;
  parameters?: unknown;
  strict?: boolean;
  needsApproval?: boolean | ((input: TInput, options?: unknown) => boolean | Promise<boolean>);
  toolApproval?: unknown;
  execute?: (input: TInput, options?: unknown) => Promise<TResult> | TResult;
  [key: string]: unknown;
}

export interface WrapAiSdkToolsOptions {
  /**
   * Opt-in AI SDK v6/v7 bridge: when true, sets `needsApproval: true` on tools
   * whose manifest policy requires approval (without overwriting a caller-provided
   * `needsApproval` property). Default `false` so Glassbooth's mid-flight
   * `onApprovalRequired` pause inside `execute()` continues uninterrupted.
   */
  syncNeedsApproval?: boolean;
}

export interface AgentGuard {
  readonly agent: AgentId;
  /** Side-effect-free check returning whether `operation` requires human/chain approval under manifest policy. */
  needsApproval(operation: string): boolean;
  /** Wrap any sync or async function with Glassbooth identity, RBAC, and policy gates. */
  wrap<TArgs extends unknown[], TResult>(
    operation: string,
    fn: (...args: TArgs) => Promise<TResult> | TResult,
    options?: WrapOperationOptions
  ): (...args: TArgs) => Promise<TResult>;

  /** Wrap a map of named tool functions (e.g., OpenAI / Anthropic handlers) in one call. */
  wrapToolMap<
    TMap extends Record<string, (...args: never[]) => unknown>
  >(
    tools: TMap,
    optionsByTool?: Partial<Record<keyof TMap, WrapOperationOptions>>
  ): {
    [K in keyof TMap]: (...args: Parameters<TMap[K]>) => Promise<Awaited<ReturnType<TMap[K]>>>;
  };

  /**
   * Wrap a map of Vercel AI SDK tool objects (`{ description, inputSchema | parameters, execute }`),
   * preserving schemas & metadata while gating every `execute` callback through Glassbooth.
   */
  wrapAiSdkTools<TMap extends Record<string, AiSdkToolLike>>(
    tools: TMap,
    optionsByTool?: Partial<Record<keyof TMap, WrapOperationOptions>>,
    adapterOptions?: WrapAiSdkToolsOptions
  ): TMap;

  /**
   * Wrap an MCP CallTool handler. By default (`failMode: 'mcp-error'`),
   * blocked invocations return a structured MCP error payload instead of
   * crashing the MCP server transport.
   */
  wrapMcpHandler<TInput, TResult extends McpToolResponse>(
    operation: string,
    handler: (input: TInput) => Promise<TResult> | TResult,
    options?: WrapOperationOptions & { failMode?: 'mcp-error' | 'throw' }
  ): (input: TInput) => Promise<TResult | McpToolResponse>;
}

// ─── Guard Factory ────────────────────────────────────────────────────────────

async function emitAudit(
  hook: AgentGuardOptions['onAudit'],
  event: GuardAuditEvent
): Promise<void> {
  if (!hook) return;
  try {
    await hook(event);
  } catch {
    // Audit observers must never suppress security enforcement
  }
}

export function createAgentGuard(options: AgentGuardOptions): AgentGuard {
  const { agent, onApprovalRequired, onAudit } = options;

  function wrap<TArgs extends unknown[], TResult>(
    operation: string,
    fn: (...args: TArgs) => Promise<TResult> | TResult,
    wrapOpts: WrapOperationOptions = {}
  ): (...args: TArgs) => Promise<TResult> {
    return async (...args: TArgs): Promise<TResult> => {
      const requestId = randomUUID();
      const start = Date.now();

      // 1. Identity verification
      const idCheck = verifyAgent(agent);
      if (!idCheck.valid) {
        const reason = `Identity verification failed for "${agent}": ${idCheck.reason}`;
        await emitAudit(onAudit, {
          requestId,
          timestamp: Date.now(),
          agent,
          operation,
          outcome: 'blocked',
          code: 'IDENTITY_INVALID',
          reason,
          durationMs: Date.now() - start,
        });
        throw new GlassboothBlockedError({
          code: 'IDENTITY_INVALID',
          agent,
          operation,
          message: reason,
        });
      }

      // 2. RBAC permissions check
      if (wrapOpts.requiredPermissions?.length) {
        const missing = wrapOpts.requiredPermissions.filter(p => !hasPermission(agent, p));
        if (missing.length > 0) {
          const reason = `Permission denied for "${agent}" on "${operation}": missing [${missing.join(', ')}]`;
          await emitAudit(onAudit, {
            requestId,
            timestamp: Date.now(),
            agent,
            operation,
            outcome: 'blocked',
            code: 'PERMISSION_DENIED',
            reason,
            durationMs: Date.now() - start,
          });
          throw new GlassboothBlockedError({
            code: 'PERMISSION_DENIED',
            agent,
            operation,
            message: reason,
          });
        }
      }

      // 2b. Budget & runaway-loop kill-switch check (when configured for agent)
      const projectedArgs = wrapOpts.fingerprintArgs ? wrapOpts.fingerprintArgs(...args) : args;
      const budgetResult = recordAndCheckBudget(
        agent,
        operation,
        wrapOpts.estimatedCostUsd ?? 0,
        canonicalizeArgs(projectedArgs)
      );
      if (!budgetResult.allowed) {
        await emitAudit(onAudit, {
          requestId,
          timestamp: Date.now(),
          agent,
          operation,
          outcome: 'blocked',
          code: 'BUDGET_EXCEEDED',
          reason: budgetResult.reason,
          durationMs: Date.now() - start,
        });
        throw new GlassboothBlockedError({
          code: 'BUDGET_EXCEEDED',
          agent,
          operation,
          message: budgetResult.reason,
        });
      }

      // 3. Policy enforcement
      const decision = enforcePolicy(agent, operation);
      let usedApprovers: AgentId[] | undefined;

      if (!decision.allowed) {
        // Fail fast if denied OR escalated for an operation not present in the agent's manifest
        // (avoids queueing a human approval that executeApproved() would reject afterward)
        if (!decision.requiresApproval || !decision.approvalChain?.length) {
          const reason = decision.escalatedTo
            ? `${decision.reason}. Register "${operation}" in "${agent}"'s manifest via registerManifest() or GLASSBOOTH_POLICY_FILE before invoking.`
            : decision.reason;
          await emitAudit(onAudit, {
            requestId,
            timestamp: Date.now(),
            agent,
            operation,
            outcome: 'blocked',
            code: 'POLICY_DENIED',
            reason,
            durationMs: Date.now() - start,
          });
          throw new GlassboothBlockedError({
            code: 'POLICY_DENIED',
            agent,
            operation,
            message: reason,
            decision,
          });
        }

        // Requires approval — check explicit approvedBy or async onApprovalRequired bridge
        const requiredChain = decision.approvalChain;
        let candidateApprovers: AgentId | AgentId[] | undefined = wrapOpts.approvedBy;

        if (!candidateApprovers) {
          if (!onApprovalRequired) {
            await emitAudit(onAudit, {
              requestId,
              timestamp: Date.now(),
              agent,
              operation,
              outcome: 'blocked',
              code: 'APPROVAL_REQUIRED',
              reason: decision.reason,
              durationMs: Date.now() - start,
            });
            throw new GlassboothBlockedError({
              code: 'APPROVAL_REQUIRED',
              agent,
              operation,
              message: decision.reason,
              requiresApproval: true,
              approvalChain: requiredChain,
              decision,
            });
          }

          const resolution = await onApprovalRequired({
            requestId,
            agent,
            operation,
            args: projectedArgs,
            approvalChain: requiredChain,
            decision,
          });

          if (!resolution.approved || !resolution.approvers) {
            const reason = resolution.reason ?? `Approval denied for "${operation}"`;
            await emitAudit(onAudit, {
              requestId,
              timestamp: Date.now(),
              agent,
              operation,
              outcome: 'blocked',
              code: 'APPROVAL_DENIED',
              reason,
              durationMs: Date.now() - start,
            });
            throw new GlassboothBlockedError({
              code: 'APPROVAL_DENIED',
              agent,
              operation,
              message: reason,
              requiresApproval: true,
              approvalChain: requiredChain,
              decision,
            });
          }

          candidateApprovers = resolution.approvers;
        }

        const approvedCheck = executeApproved(agent, operation, candidateApprovers);
        if (!approvedCheck.allowed) {
          await emitAudit(onAudit, {
            requestId,
            timestamp: Date.now(),
            agent,
            operation,
            outcome: 'blocked',
            code: 'APPROVAL_REJECTED',
            reason: approvedCheck.reason,
            approvers: Array.isArray(candidateApprovers) ? candidateApprovers : [candidateApprovers],
            durationMs: Date.now() - start,
          });
          throw new GlassboothBlockedError({
            code: 'APPROVAL_REJECTED',
            agent,
            operation,
            message: approvedCheck.reason,
            requiresApproval: true,
            approvalChain: requiredChain,
            decision: approvedCheck,
          });
        }

        usedApprovers = Array.isArray(candidateApprovers)
          ? [...candidateApprovers]
          : [candidateApprovers];
      }

      // 4. Execute underlying handler
      try {
        const result = await fn(...args);
        await emitAudit(onAudit, {
          requestId,
          timestamp: Date.now(),
          agent,
          operation,
          outcome: 'allowed',
          reason: usedApprovers
            ? `Executed with approval from [${usedApprovers.join(', ')}]`
            : decision.reason,
          approvers: usedApprovers,
          durationMs: Date.now() - start,
        });
        return result;
      } catch (err) {
        await emitAudit(onAudit, {
          requestId,
          timestamp: Date.now(),
          agent,
          operation,
          outcome: 'error',
          reason: err instanceof Error ? err.message : String(err),
          approvers: usedApprovers,
          durationMs: Date.now() - start,
        });
        throw err;
      }
    };
  }

  function wrapToolMap<TMap extends Record<string, (...args: never[]) => unknown>>(
    tools: TMap,
    optionsByTool: Partial<Record<keyof TMap, WrapOperationOptions>> = {}
  ): {
    [K in keyof TMap]: (...args: Parameters<TMap[K]>) => Promise<Awaited<ReturnType<TMap[K]>>>;
  } {
    const wrapped = {} as {
      [K in keyof TMap]: (...args: Parameters<TMap[K]>) => Promise<Awaited<ReturnType<TMap[K]>>>;
    };

    for (const key of Object.keys(tools) as Array<keyof TMap>) {
      const fn = tools[key] as unknown as (...args: Parameters<TMap[typeof key]>) => ReturnType<TMap[typeof key]>;
      wrapped[key] = wrap(
        String(key),
        fn,
        optionsByTool[key]
      ) as (...args: Parameters<TMap[typeof key]>) => Promise<Awaited<ReturnType<TMap[typeof key]>>>;
    }

    return wrapped;
  }

  function needsApproval(operation: string): boolean {
    const decision = evaluatePolicyDryRun(agent, operation);
    return Boolean(!decision.allowed && decision.requiresApproval);
  }

  function wrapAiSdkTools<TMap extends Record<string, AiSdkToolLike>>(
    tools: TMap,
    optionsByTool: Partial<Record<keyof TMap, WrapOperationOptions>> = {},
    adapterOptions: WrapAiSdkToolsOptions = {}
  ): TMap {
    const wrapped = {} as TMap;
    for (const key of Object.keys(tools) as Array<keyof TMap>) {
      const def = tools[key];
      const syncFlag =
        Boolean(adapterOptions.syncNeedsApproval) &&
        def &&
        def.needsApproval === undefined &&
        needsApproval(String(key));

      if (def && typeof def.execute === 'function') {
        const originalExecute = def.execute.bind(def);
        const toolOpts = optionsByTool[key];
        const guardedExecute = wrap(
          String(key),
          (input: unknown, execOptions?: unknown) => originalExecute(input, execOptions),
          {
            ...toolOpts,
            fingerprintArgs: toolOpts?.fingerprintArgs ?? ((input: unknown) => [input]),
          }
        );
        wrapped[key] = {
          ...def,
          ...(syncFlag ? { needsApproval: true } : {}),
          execute: guardedExecute,
        };
      } else if (def && syncFlag) {
        wrapped[key] = {
          ...def,
          needsApproval: true,
        };
      } else {
        wrapped[key] = def;
      }
    }
    return wrapped;
  }

  function wrapMcpHandler<TInput, TResult extends McpToolResponse>(
    operation: string,
    handler: (input: TInput) => Promise<TResult> | TResult,
    handlerOpts: WrapOperationOptions & { failMode?: 'mcp-error' | 'throw' } = {}
  ): (input: TInput) => Promise<TResult | McpToolResponse> {
    const failMode = handlerOpts.failMode ?? 'mcp-error';
    const guarded = wrap<[TInput], TResult>(operation, handler, handlerOpts);

    return async (input: TInput): Promise<TResult | McpToolResponse> => {
      try {
        return await guarded(input);
      } catch (err) {
        if (err instanceof GlassboothBlockedError && failMode === 'mcp-error') {
          return {
            isError: true,
            content: [
              {
                type: 'text',
                text: `[GLASSBOOTH:${err.code}] ${err.message}`,
              },
            ],
          };
        }
        throw err;
      }
    };
  }

  return {
    agent,
    needsApproval,
    wrap,
    wrapToolMap,
    wrapAiSdkTools,
    wrapMcpHandler,
  };
}
