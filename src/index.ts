/**
 * Glassbooth Core — Transparent Security & Containment Layer for Autonomous AI Agents
 *
 * Barrel entry point exposing identity, policy enforcement, RBAC, orchestration,
 * drop-in tool guards, budget/loop kill-switches, transparent MCP stdio proxy,
 * permission-gated tools, dynamic plugins, versioned extensions, and built-in agents.
 */

export * from './core/agent_identity.js';
export * from './core/agent_manifest.js';
export * from './core/agent_roles.js';
export * from './core/orchestrator.js';
export * from './core/tool_guard.js';
export * from './core/budget_guard.js';
export * from './core/mcp_proxy.js';
export * from './tools/index.js';
export * from './plugins/plugin_registry.js';
export * from './extensions/extension_manager.js';
export * from './agents/index.js';

import { resetIdentityState } from './core/agent_identity.js';
import { resetPolicyState } from './core/agent_manifest.js';
import { resetRoleState } from './core/agent_roles.js';
import { resetBudgetState } from './core/budget_guard.js';
import { clearTools, resetMetrics } from './tools/tool_registry.js';
import { setDatabaseAdapter } from './tools/builtin_tools.js';
import { resetPluginState } from './plugins/plugin_registry.js';
import { resetExtensionState } from './extensions/extension_manager.js';

/**
 * Reset all in-memory Glassbooth registries (identity, policy, roles, budgets,
 * tools, database adapter, plugins, and extensions). Useful for test isolation.
 */
export function resetAllState(): void {
  resetIdentityState();
  resetPolicyState();
  resetRoleState();
  resetBudgetState();
  clearTools();
  resetMetrics();
  setDatabaseAdapter(null);
  resetPluginState();
  resetExtensionState();
}
