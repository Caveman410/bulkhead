/**
 * Glassbooth Tool Registry — Guarded Tool Execution with Identity, RBAC & Schema Gates
 *
 * Every executeTool() invocation enforces three deterministic gates BEFORE running:
 *  1. Cryptographic identity verification via verifyAgent(context.agent)
 *  2. RBAC permission check via hasPermission(context.agent, perm) for all requiredPermissions
 *  3. Runtime parameter validation via validateInput(toolName, input)
 */

import { verifyAgent, type AgentId } from '../core/agent_identity.js';
import { hasPermission, type PermissionScope } from '../core/agent_roles.js';

// ─── Types ────────────────────────────────────────────────────────────────────

export type ToolCategory =
  | 'http' | 'database' | 'filesystem' | 'code' | 'search'
  | 'transform' | 'validate' | 'notify' | 'auth' | 'cache'
  | 'monitoring' | 'deployment';

export interface ToolParameter {
  name: string;
  type: 'string' | 'number' | 'boolean' | 'object' | 'array';
  required: boolean;
  description: string;
  default?: unknown;
  enum?: string[];
  pattern?: string;
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export interface ToolDefinition<TInput = any, TOutput = unknown> {
  name: string;
  version: string;
  category: ToolCategory;
  description: string;
  parameters: ToolParameter[];
  requiredPermissions: PermissionScope[];
  timeout: number;
  retryable: boolean;
  maxRetries: number;
  execute: (input: TInput, context: ToolContext) => Promise<TOutput>;
}

export interface ToolContext {
  agent: AgentId;
  requestId: string;
  startedAt: number;
  metadata?: Record<string, unknown>;
}

export interface ToolExecutionResult<T = unknown> {
  success: boolean;
  data?: T;
  error?: string;
  durationMs: number;
  retryCount: number;
  toolName: string;
  agent: AgentId;
}

export interface ToolMetrics {
  totalCalls: number;
  successCount: number;
  failureCount: number;
  avgDurationMs: number;
  lastCalledAt: number | null;
  lastError: string | null;
}

// ─── Registry ─────────────────────────────────────────────────────────────────

const tools = new Map<string, ToolDefinition>();
const metrics = new Map<string, ToolMetrics>();

function initMetrics(): ToolMetrics {
  return {
    totalCalls: 0,
    successCount: 0,
    failureCount: 0,
    avgDurationMs: 0,
    lastCalledAt: null,
    lastError: null,
  };
}

// ─── Public API ───────────────────────────────────────────────────────────────

export function registerTool<TInput, TOutput>(tool: ToolDefinition<TInput, TOutput>): void {
  if (tools.has(tool.name)) {
    throw new Error(`Tool "${tool.name}" is already registered`);
  }
  tools.set(tool.name, tool as ToolDefinition);
  metrics.set(tool.name, initMetrics());
}

export function unregisterTool(name: string): boolean {
  metrics.delete(name);
  return tools.delete(name);
}

export function clearTools(): void {
  tools.clear();
  metrics.clear();
}

export function getTool(name: string): ToolDefinition | undefined {
  return tools.get(name);
}

export function listTools(category?: ToolCategory): ToolDefinition[] {
  const all = Array.from(tools.values());
  if (category) return all.filter(t => t.category === category);
  return all;
}

export function validateInput(
  toolName: string,
  input: Record<string, unknown>
): { valid: boolean; errors: string[] } {
  const tool = tools.get(toolName);
  if (!tool) return { valid: false, errors: [`Tool "${toolName}" not found`] };

  if (typeof input !== 'object' || input === null || Array.isArray(input)) {
    return { valid: false, errors: ['Tool input must be a non-null plain object'] };
  }

  const errors: string[] = [];
  for (const param of tool.parameters) {
    const value = input[param.name];

    if (param.required && (value === undefined || value === null)) {
      errors.push(`Missing required parameter: ${param.name}`);
      continue;
    }

    if (value !== undefined && value !== null) {
      const actualType = Array.isArray(value) ? 'array' : typeof value;
      if (actualType !== param.type) {
        errors.push(`Parameter "${param.name}" expected ${param.type}, got ${actualType}`);
      }

      if (param.enum && typeof value === 'string' && !param.enum.includes(value)) {
        errors.push(`Parameter "${param.name}" must be one of: ${param.enum.join(', ')}`);
      }

      if (param.pattern && typeof value === 'string') {
        if (!new RegExp(param.pattern).test(value)) {
          errors.push(`Parameter "${param.name}" does not match pattern: ${param.pattern}`);
        }
      }
    }
  }

  return { valid: errors.length === 0, errors };
}

export async function executeTool<T = unknown>(
  toolName: string,
  input: unknown,
  context: ToolContext
): Promise<ToolExecutionResult<T>> {
  const tool = tools.get(toolName);
  if (!tool) {
    return {
      success: false,
      error: `Tool "${toolName}" not found`,
      durationMs: 0,
      retryCount: 0,
      toolName,
      agent: context.agent,
    };
  }

  const toolMetrics = metrics.get(toolName)!;

  // Gate 1: Cryptographic identity verification
  const identityCheck = verifyAgent(context.agent);
  if (!identityCheck.valid) {
    const error = `Identity verification failed for "${context.agent}": ${identityCheck.reason}`;
    toolMetrics.totalCalls++;
    toolMetrics.failureCount++;
    toolMetrics.lastCalledAt = Date.now();
    toolMetrics.lastError = error;
    return { success: false, error, durationMs: 0, retryCount: 0, toolName, agent: context.agent };
  }

  // Gate 2: RBAC permission enforcement
  const missingPermissions = tool.requiredPermissions.filter(p => !hasPermission(context.agent, p));
  if (missingPermissions.length > 0) {
    const error = `Permission denied for "${context.agent}" on tool "${toolName}": missing [${missingPermissions.join(', ')}]`;
    toolMetrics.totalCalls++;
    toolMetrics.failureCount++;
    toolMetrics.lastCalledAt = Date.now();
    toolMetrics.lastError = error;
    return { success: false, error, durationMs: 0, retryCount: 0, toolName, agent: context.agent };
  }

  // Gate 3: Schema input validation
  const validation = validateInput(toolName, input as Record<string, unknown>);
  if (!validation.valid) {
    const error = `Input validation failed for "${toolName}": ${validation.errors.join('; ')}`;
    toolMetrics.totalCalls++;
    toolMetrics.failureCount++;
    toolMetrics.lastCalledAt = Date.now();
    toolMetrics.lastError = error;
    return { success: false, error, durationMs: 0, retryCount: 0, toolName, agent: context.agent };
  }

  let lastError: string | null = null;
  let retryCount = 0;

  for (let attempt = 0; attempt <= (tool.retryable ? tool.maxRetries : 0); attempt++) {
    const start = Date.now();
    let timer: ReturnType<typeof setTimeout> | undefined;

    try {
      const result = await Promise.race([
        tool.execute(input, context),
        new Promise<never>((_, reject) => {
          timer = setTimeout(
            () => reject(new Error(`Tool "${toolName}" timed out after ${tool.timeout}ms`)),
            tool.timeout
          );
        }),
      ]);

      const duration = Date.now() - start;
      toolMetrics.totalCalls++;
      toolMetrics.successCount++;
      toolMetrics.avgDurationMs =
        (toolMetrics.avgDurationMs * (toolMetrics.totalCalls - 1) + duration) / toolMetrics.totalCalls;
      toolMetrics.lastCalledAt = Date.now();

      return {
        success: true,
        data: result as T,
        durationMs: duration,
        retryCount,
        toolName,
        agent: context.agent,
      };
    } catch (err) {
      lastError = err instanceof Error ? err.message : String(err);
      retryCount = attempt;

      if (attempt < (tool.retryable ? tool.maxRetries : 0)) {
        await new Promise(resolve => setTimeout(resolve, 100 * Math.pow(2, attempt)));
      }
    } finally {
      if (timer !== undefined) clearTimeout(timer);
    }
  }

  const duration = Date.now() - context.startedAt;
  toolMetrics.totalCalls++;
  toolMetrics.failureCount++;
  toolMetrics.lastCalledAt = Date.now();
  toolMetrics.lastError = lastError;

  return {
    success: false,
    error: lastError ?? 'Unknown error',
    durationMs: duration,
    retryCount,
    toolName,
    agent: context.agent,
  };
}

export function getToolMetrics(name: string): ToolMetrics | undefined {
  return metrics.get(name) ? { ...metrics.get(name)! } : undefined;
}

export function getAllToolMetrics(): Record<string, ToolMetrics> {
  const result: Record<string, ToolMetrics> = {};
  for (const [name, m] of metrics) {
    result[name] = { ...m };
  }
  return result;
}

export function resetMetrics(name?: string): void {
  if (name) {
    metrics.set(name, initMetrics());
  } else {
    for (const [n] of metrics) {
      metrics.set(n, initMetrics());
    }
  }
}
