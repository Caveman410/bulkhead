/**
 * Glassbooth Plugin Registry — Dynamic plugin lifecycle management
 *
 * Plugins extend agent capabilities at runtime without modifying core code.
 * Each plugin declares its hooks, dependencies, and compatibility constraints.
 *
 * Features:
 *  - Hot-load and hot-unload plugins without restarting agents
 *  - Dependency resolution between plugins
 *  - Lifecycle hooks: onLoad, onUnload, onAgentInit, onBeforeExecute, onAfterExecute
 *  - Agent allowlist scoping and declared permission metadata
 *  - Version compatibility metadata
 *  - Plugin health monitoring and auto-disable on failure
 */

import type { AgentId } from '../core/agent_identity.js';
import type { PermissionScope } from '../core/agent_roles.js';
import type { ToolDefinition } from '../tools/tool_registry.js';

// ─── Types ────────────────────────────────────────────────────────────────────

export type PluginState = 'registered' | 'loading' | 'active' | 'error' | 'disabled' | 'unloaded';

export interface PluginManifest {
  name: string;
  version: string;
  description: string;
  author: string;
  license: string;
  compatibility: {
    glassboothVersion: string;      // semver range e.g. ">=2.0.0"
    nodeVersion?: string;           // semver range
    requiredPlugins?: string[];     // plugin names this depends on
    conflictsWith?: string[];       // plugins that can't coexist
  };
  permissions: PermissionScope[];    // permissions the plugin declares
  agents?: AgentId[];                // restrict to specific agents (omitted = all)
  tags: string[];
}

export interface PluginHooks {
  onLoad?: (context: PluginContext) => Promise<void> | void;
  onUnload?: (context: PluginContext) => Promise<void> | void;
  onAgentInit?: (agent: AgentId, context: PluginContext) => Promise<void> | void;
  onBeforeExecute?: (agent: AgentId, operation: string, context: PluginContext) => Promise<{ proceed: boolean; reason?: string }>;
  onAfterExecute?: (agent: AgentId, operation: string, result: unknown, context: PluginContext) => Promise<void> | void;
  onError?: (agent: AgentId, error: Error, context: PluginContext) => Promise<void> | void;
  onHealthCheck?: (context: PluginContext) => Promise<{ healthy: boolean; detail?: string }>;
}

export interface PluginDefinition {
  manifest: PluginManifest;
  hooks: PluginHooks;
  tools?: ToolDefinition[];          // tools this plugin provides
  middleware?: PluginMiddleware[];    // middleware to inject
  config?: Record<string, unknown>;  // plugin-specific configuration
}

export interface PluginContext {
  pluginName: string;
  config: Record<string, unknown>;
  logger: PluginLogger;
  store: PluginStore;
}

export interface PluginLogger {
  info(message: string, data?: unknown): void;
  warn(message: string, data?: unknown): void;
  error(message: string, data?: unknown): void;
  debug(message: string, data?: unknown): void;
}

export interface PluginStore {
  get<T>(key: string): T | undefined;
  set(key: string, value: unknown): void;
  delete(key: string): boolean;
  clear(): void;
}

export interface PluginMiddleware {
  name: string;
  priority: number;
  handler: (agent: AgentId, operation: string, next: () => Promise<unknown>) => Promise<unknown>;
}

export interface PluginStatus {
  name: string;
  version: string;
  state: PluginState;
  loadedAt: number | null;
  lastError: string | null;
  errorCount: number;
  toolCount: number;
  middlewareCount: number;
  dependents: string[];
  dependencies: string[];
}

export interface PluginEvent {
  type: 'loaded' | 'unloaded' | 'error' | 'disabled' | 'enabled';
  plugin: string;
  timestamp: number;
  detail?: string;
}

type PluginEventListener = (event: PluginEvent) => void;

// ─── Plugin Store Implementation ──────────────────────────────────────────────

class InMemoryPluginStore implements PluginStore {
  private data = new Map<string, unknown>();

  get<T>(key: string): T | undefined {
    return this.data.get(key) as T | undefined;
  }
  set(key: string, value: unknown): void {
    this.data.set(key, value);
  }
  delete(key: string): boolean {
    return this.data.delete(key);
  }
  clear(): void {
    this.data.clear();
  }
}

// ─── Plugin Logger Implementation ─────────────────────────────────────────────

function createPluginLogger(pluginName: string): PluginLogger {
  const prefix = `[plugin:${pluginName}]`;
  return {
    info: (msg, data) => console.log(`${prefix} INFO: ${msg}`, data ?? ''),
    warn: (msg, data) => console.warn(`${prefix} WARN: ${msg}`, data ?? ''),
    error: (msg, data) => console.error(`${prefix} ERROR: ${msg}`, data ?? ''),
    debug: (msg, data) => console.log(`${prefix} DEBUG: ${msg}`, data ?? ''),
  };
}

// ─── Registry State ───────────────────────────────────────────────────────────

interface RegisteredPlugin {
  definition: PluginDefinition;
  state: PluginState;
  loadedAt: number | null;
  lastError: string | null;
  errorCount: number;
  store: PluginStore;
  context: PluginContext;
}

const plugins = new Map<string, RegisteredPlugin>();
const eventLog: PluginEvent[] = [];
const eventListeners: PluginEventListener[] = [];

const MAX_ERRORS_BEFORE_DISABLE = 5;
const MAX_EVENT_LOG = 500;

// ─── Event System ─────────────────────────────────────────────────────────────

function emit(event: PluginEvent): void {
  eventLog.push(event);
  if (eventLog.length > MAX_EVENT_LOG) eventLog.splice(0, eventLog.length - MAX_EVENT_LOG);
  for (const listener of eventListeners) {
    try { listener(event); } catch { /* swallow */ }
  }
}

export function onPluginEvent(listener: PluginEventListener): () => void {
  eventListeners.push(listener);
  return () => {
    const idx = eventListeners.indexOf(listener);
    if (idx >= 0) eventListeners.splice(idx, 1);
  };
}

// ─── Dependency Resolution ────────────────────────────────────────────────────

function checkDependencies(manifest: PluginManifest): { satisfied: boolean; missing: string[] } {
  const missing: string[] = [];
  for (const dep of manifest.compatibility.requiredPlugins ?? []) {
    const depPlugin = plugins.get(dep);
    if (!depPlugin || depPlugin.state !== 'active') {
      missing.push(dep);
    }
  }
  return { satisfied: missing.length === 0, missing };
}

function checkConflicts(manifest: PluginManifest): { hasConflicts: boolean; conflicts: string[] } {
  const conflicts: string[] = [];
  for (const conflict of manifest.compatibility.conflictsWith ?? []) {
    const conflictPlugin = plugins.get(conflict);
    if (conflictPlugin && conflictPlugin.state === 'active') {
      conflicts.push(conflict);
    }
  }
  return { hasConflicts: conflicts.length > 0, conflicts };
}

function getDependents(pluginName: string): string[] {
  const dependents: string[] = [];
  for (const [name, plugin] of plugins) {
    if (plugin.definition.manifest.compatibility.requiredPlugins?.includes(pluginName)) {
      dependents.push(name);
    }
  }
  return dependents;
}

// ─── Public API ───────────────────────────────────────────────────────────────

export function registerPlugin(definition: PluginDefinition): void {
  const { name } = definition.manifest;

  if (plugins.has(name)) {
    throw new Error(`Plugin "${name}" is already registered. Unregister first.`);
  }

  const store = new InMemoryPluginStore();
  const context: PluginContext = {
    pluginName: name,
    config: definition.config ?? {},
    logger: createPluginLogger(name),
    store,
  };

  plugins.set(name, {
    definition,
    state: 'registered',
    loadedAt: null,
    lastError: null,
    errorCount: 0,
    store,
    context,
  });
}

export async function loadPlugin(name: string): Promise<{ success: boolean; error?: string }> {
  const plugin = plugins.get(name);
  if (!plugin) return { success: false, error: `Plugin "${name}" not found` };
  if (plugin.state === 'active') return { success: true };

  plugin.state = 'loading';

  // Check dependencies
  const depCheck = checkDependencies(plugin.definition.manifest);
  if (!depCheck.satisfied) {
    plugin.state = 'error';
    plugin.lastError = `Missing dependencies: ${depCheck.missing.join(', ')}`;
    return { success: false, error: plugin.lastError };
  }

  // Check conflicts
  const conflictCheck = checkConflicts(plugin.definition.manifest);
  if (conflictCheck.hasConflicts) {
    plugin.state = 'error';
    plugin.lastError = `Conflicts with active plugins: ${conflictCheck.conflicts.join(', ')}`;
    return { success: false, error: plugin.lastError };
  }

  // Run onLoad hook
  try {
    if (plugin.definition.hooks.onLoad) {
      await plugin.definition.hooks.onLoad(plugin.context);
    }
    plugin.state = 'active';
    plugin.loadedAt = Date.now();
    plugin.lastError = null;
    emit({ type: 'loaded', plugin: name, timestamp: Date.now() });
    return { success: true };
  } catch (err) {
    plugin.state = 'error';
    plugin.lastError = err instanceof Error ? err.message : String(err);
    plugin.errorCount++;
    emit({ type: 'error', plugin: name, timestamp: Date.now(), detail: plugin.lastError });
    return { success: false, error: plugin.lastError };
  }
}

export async function unloadPlugin(name: string, force = false): Promise<{ success: boolean; error?: string }> {
  const plugin = plugins.get(name);
  if (!plugin) return { success: false, error: `Plugin "${name}" not found` };

  // Check dependents
  if (!force) {
    const dependents = getDependents(name);
    const activeDependents = dependents.filter(d => plugins.get(d)?.state === 'active');
    if (activeDependents.length > 0) {
      return { success: false, error: `Cannot unload: active plugins depend on "${name}": ${activeDependents.join(', ')}` };
    }
  }

  try {
    if (plugin.definition.hooks.onUnload) {
      await plugin.definition.hooks.onUnload(plugin.context);
    }
  } catch {
    // Best-effort cleanup
  }

  plugin.state = 'unloaded';
  plugin.store.clear();
  emit({ type: 'unloaded', plugin: name, timestamp: Date.now() });
  return { success: true };
}

export function unregisterPlugin(name: string): boolean {
  const plugin = plugins.get(name);
  if (!plugin) return false;
  if (plugin.state === 'active') {
    throw new Error(`Cannot unregister active plugin "${name}". Unload it first.`);
  }
  return plugins.delete(name);
}

export function disablePlugin(name: string): void {
  const plugin = plugins.get(name);
  if (!plugin) throw new Error(`Plugin "${name}" not found`);
  plugin.state = 'disabled';
  emit({ type: 'disabled', plugin: name, timestamp: Date.now() });
}

export function enablePlugin(name: string): void {
  const plugin = plugins.get(name);
  if (!plugin) throw new Error(`Plugin "${name}" not found`);
  if (plugin.state !== 'disabled') throw new Error(`Plugin "${name}" is not disabled`);
  plugin.state = 'registered';
  plugin.errorCount = 0;
  emit({ type: 'enabled', plugin: name, timestamp: Date.now() });
}

// ─── Hook Execution ───────────────────────────────────────────────────────────

export async function executeBeforeHooks(
  agent: AgentId,
  operation: string
): Promise<{ proceed: boolean; blockedBy?: string; reason?: string }> {
  for (const [name, plugin] of plugins) {
    if (plugin.state !== 'active') continue;
    if (plugin.definition.manifest.agents && !plugin.definition.manifest.agents.includes(agent)) continue;

    if (plugin.definition.hooks.onBeforeExecute) {
      try {
        const result = await plugin.definition.hooks.onBeforeExecute(agent, operation, plugin.context);
        if (!result.proceed) {
          return { proceed: false, blockedBy: name, reason: result.reason };
        }
      } catch (err) {
        plugin.errorCount++;
        plugin.lastError = err instanceof Error ? err.message : String(err);
        if (plugin.errorCount >= MAX_ERRORS_BEFORE_DISABLE) {
          plugin.state = 'disabled';
          emit({ type: 'disabled', plugin: name, timestamp: Date.now(), detail: `Auto-disabled after ${plugin.errorCount} errors` });
        }
      }
    }
  }
  return { proceed: true };
}

export async function executeAfterHooks(
  agent: AgentId,
  operation: string,
  result: unknown
): Promise<void> {
  for (const [_name, plugin] of plugins) {
    if (plugin.state !== 'active') continue;
    if (plugin.definition.manifest.agents && !plugin.definition.manifest.agents.includes(agent)) continue;

    if (plugin.definition.hooks.onAfterExecute) {
      try {
        await plugin.definition.hooks.onAfterExecute(agent, operation, result, plugin.context);
      } catch (err) {
        plugin.errorCount++;
        plugin.lastError = err instanceof Error ? err.message : String(err);
      }
    }
  }
}

export async function executeErrorHooks(agent: AgentId, error: Error): Promise<void> {
  for (const [, plugin] of plugins) {
    if (plugin.state !== 'active') continue;
    if (plugin.definition.hooks.onError) {
      try {
        await plugin.definition.hooks.onError(agent, error, plugin.context);
      } catch { /* swallow to prevent error loops */ }
    }
  }
}

// ─── Middleware Pipeline ──────────────────────────────────────────────────────

export function getMiddlewarePipeline(): PluginMiddleware[] {
  const middleware: PluginMiddleware[] = [];
  for (const [, plugin] of plugins) {
    if (plugin.state !== 'active') continue;
    if (plugin.definition.middleware) {
      middleware.push(...plugin.definition.middleware);
    }
  }
  return middleware.sort((a, b) => a.priority - b.priority);
}

// ─── Plugin Tools ─────────────────────────────────────────────────────────────

export function getPluginTools(): ToolDefinition[] {
  const tools: ToolDefinition[] = [];
  for (const [, plugin] of plugins) {
    if (plugin.state !== 'active') continue;
    if (plugin.definition.tools) {
      tools.push(...plugin.definition.tools);
    }
  }
  return tools;
}

// ─── Health Checks ────────────────────────────────────────────────────────────

export async function checkPluginHealth(): Promise<Record<string, { healthy: boolean; detail?: string }>> {
  const results: Record<string, { healthy: boolean; detail?: string }> = {};

  for (const [name, plugin] of plugins) {
    if (plugin.state !== 'active') {
      results[name] = { healthy: false, detail: `Plugin state: ${plugin.state}` };
      continue;
    }

    if (plugin.definition.hooks.onHealthCheck) {
      try {
        results[name] = await plugin.definition.hooks.onHealthCheck(plugin.context);
      } catch (err) {
        results[name] = { healthy: false, detail: err instanceof Error ? err.message : String(err) };
      }
    } else {
      results[name] = { healthy: true, detail: 'No health check defined — assuming healthy' };
    }
  }

  return results;
}

// ─── Query Helpers ────────────────────────────────────────────────────────────

export function getPluginStatus(name: string): PluginStatus | undefined {
  const plugin = plugins.get(name);
  if (!plugin) return undefined;

  return {
    name: plugin.definition.manifest.name,
    version: plugin.definition.manifest.version,
    state: plugin.state,
    loadedAt: plugin.loadedAt,
    lastError: plugin.lastError,
    errorCount: plugin.errorCount,
    toolCount: plugin.definition.tools?.length ?? 0,
    middlewareCount: plugin.definition.middleware?.length ?? 0,
    dependents: getDependents(name),
    dependencies: plugin.definition.manifest.compatibility.requiredPlugins ?? [],
  };
}

export function listPlugins(filter?: { state?: PluginState; tag?: string }): PluginStatus[] {
  const result: PluginStatus[] = [];
  for (const [name, plugin] of plugins) {
    if (filter?.state && plugin.state !== filter.state) continue;
    if (filter?.tag && !plugin.definition.manifest.tags.includes(filter.tag)) continue;
    result.push(getPluginStatus(name)!);
  }
  return result;
}

export function getEventLog(limit = 50): PluginEvent[] {
  return eventLog.slice(-limit);
}

export function resetPluginState(): void {
  plugins.clear();
  eventLog.length = 0;
  eventListeners.length = 0;
}
