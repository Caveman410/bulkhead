/**
 * Glassbooth Extension Manager — Hot-loadable capability extensions
 *
 * Extensions bundle multiple plugins, tools, and validated configuration
 * into cohesive feature packs with versioned upgrades and automatic rollback.
 *
 * Features:
 *  - Feature pack registration and lifecycle management
 *  - Extension dependency graph resolution
 *  - Configuration schema validation per extension
 *  - Versioned extension upgrades with automatic rollback on failure
 *  - Namespaced plugin and tool isolation per extension
 */

import type { ToolDefinition } from '../tools/tool_registry.js';
import type { PluginDefinition } from '../plugins/plugin_registry.js';
import { registerPlugin, loadPlugin, unloadPlugin, unregisterPlugin } from '../plugins/plugin_registry.js';
import { registerTool, unregisterTool } from '../tools/tool_registry.js';

// ─── Types ────────────────────────────────────────────────────────────────────

export type ExtensionState = 'registered' | 'installing' | 'active' | 'inactive' | 'error' | 'upgrading';

export interface ExtensionManifest {
  name: string;
  version: string;
  displayName: string;
  description: string;
  author: string;
  license: string;
  category: ExtensionCategory;
  tags: string[];
  icon?: string;
  homepage?: string;
  repository?: string;
  compatibility: {
    glassboothVersion: string;
    requiredExtensions?: string[];
    optionalExtensions?: string[];
  };
  configSchema?: ConfigSchemaField[];
}

export type ExtensionCategory =
  | 'ai-provider'      // LLM integrations (OpenRouter, Ollama, etc.)
  | 'data-source'      // Database, API, file connectors
  | 'security'         // Auth, encryption, audit enhancements
  | 'monitoring'       // Observability, alerting, dashboards
  | 'workflow'         // Workflow templates and automation
  | 'integration'      // Third-party service integrations
  | 'developer'        // Dev tools, linting, formatting
  | 'ui'               // Dashboard and visualization
  | 'storage'          // File storage, caching backends
  | 'communication';   // Messaging, notifications

export interface ConfigSchemaField {
  name: string;
  type: 'string' | 'number' | 'boolean' | 'select' | 'secret';
  required: boolean;
  description: string;
  default?: unknown;
  options?: string[];       // for 'select' type
  validation?: string;      // regex pattern
}

export interface ExtensionDefinition {
  manifest: ExtensionManifest;
  plugins?: PluginDefinition[];
  tools?: ToolDefinition[];
  config?: Record<string, unknown>;
  onInstall?: (config: Record<string, unknown>) => Promise<void> | void;
  onUninstall?: () => Promise<void> | void;
  onUpgrade?: (fromVersion: string, toVersion: string) => Promise<void> | void;
  onActivate?: () => Promise<void> | void;
  onDeactivate?: () => Promise<void> | void;
}

export interface ExtensionStatus {
  name: string;
  displayName: string;
  version: string;
  state: ExtensionState;
  category: ExtensionCategory;
  installedAt: number | null;
  lastError: string | null;
  pluginCount: number;
  toolCount: number;
  dependencies: string[];
  dependents: string[];
  configValid: boolean;
}

export interface ExtensionUpgradeResult {
  success: boolean;
  fromVersion: string;
  toVersion: string;
  rollbackAvailable: boolean;
  error?: string;
}

// ─── Registry State ───────────────────────────────────────────────────────────

interface RegisteredExtension {
  definition: ExtensionDefinition;
  state: ExtensionState;
  installedAt: number | null;
  lastError: string | null;
  previousVersion?: ExtensionDefinition; // for rollback
  registeredPlugins: string[];
  registeredTools: string[];
}

const extensions = new Map<string, RegisteredExtension>();

// ─── Config Validation ────────────────────────────────────────────────────────

function validateConfig(
  config: Record<string, unknown>,
  schema: ConfigSchemaField[]
): { valid: boolean; errors: string[] } {
  const errors: string[] = [];

  for (const field of schema) {
    const value = config[field.name];

    if (field.required && (value === undefined || value === null || value === '')) {
      errors.push(`Missing required config: ${field.name}`);
      continue;
    }

    if (value !== undefined && value !== null) {
      switch (field.type) {
        case 'string':
        case 'secret':
          if (typeof value !== 'string') errors.push(`${field.name} must be a string`);
          if (field.validation && typeof value === 'string' && !new RegExp(field.validation).test(value)) {
            errors.push(`${field.name} does not match pattern: ${field.validation}`);
          }
          break;
        case 'number':
          if (typeof value !== 'number') errors.push(`${field.name} must be a number`);
          break;
        case 'boolean':
          if (typeof value !== 'boolean') errors.push(`${field.name} must be a boolean`);
          break;
        case 'select':
          if (field.options && !field.options.includes(String(value))) {
            errors.push(`${field.name} must be one of: ${field.options.join(', ')}`);
          }
          break;
      }
    }
  }

  return { valid: errors.length === 0, errors };
}

// ─── Dependency Resolution ────────────────────────────────────────────────────

function resolveDependencies(name: string): { order: string[]; missing: string[] } {
  const visited = new Set<string>();
  const order: string[] = [];
  const missing: string[] = [];

  function visit(extName: string): void {
    if (visited.has(extName)) return;
    visited.add(extName);

    const ext = extensions.get(extName);
    if (!ext) {
      missing.push(extName);
      return;
    }

    const deps = ext.definition.manifest.compatibility.requiredExtensions ?? [];
    for (const dep of deps) {
      visit(dep);
    }

    order.push(extName);
  }

  visit(name);
  return { order, missing };
}

function getDependents(name: string): string[] {
  const dependents: string[] = [];
  for (const [extName, ext] of extensions) {
    const deps = ext.definition.manifest.compatibility.requiredExtensions ?? [];
    if (deps.includes(name)) dependents.push(extName);
  }
  return dependents;
}

// ─── Public API ───────────────────────────────────────────────────────────────

export function registerExtension(definition: ExtensionDefinition): void {
  const { name } = definition.manifest;
  if (extensions.has(name)) {
    throw new Error(`Extension "${name}" is already registered`);
  }

  extensions.set(name, {
    definition,
    state: 'registered',
    installedAt: null,
    lastError: null,
    registeredPlugins: [],
    registeredTools: [],
  });
}

export async function installExtension(
  name: string,
  config?: Record<string, unknown>
): Promise<{ success: boolean; error?: string }> {
  const ext = extensions.get(name);
  if (!ext) return { success: false, error: `Extension "${name}" not found` };
  if (ext.state === 'active') return { success: true };

  ext.state = 'installing';

  // Validate config
  const mergedConfig = { ...ext.definition.config, ...config };
  if (ext.definition.manifest.configSchema) {
    const validation = validateConfig(mergedConfig, ext.definition.manifest.configSchema);
    if (!validation.valid) {
      ext.state = 'error';
      ext.lastError = `Config validation failed: ${validation.errors.join('; ')}`;
      return { success: false, error: ext.lastError };
    }
  }

  // Resolve dependencies
  const { order, missing } = resolveDependencies(name);
  if (missing.length > 0) {
    ext.state = 'error';
    ext.lastError = `Missing dependencies: ${missing.join(', ')}`;
    return { success: false, error: ext.lastError };
  }

  // Install dependencies first
  for (const depName of order) {
    if (depName === name) continue;
    const dep = extensions.get(depName);
    if (dep && dep.state !== 'active') {
      const result = await installExtension(depName);
      if (!result.success) {
        ext.state = 'error';
        ext.lastError = `Dependency "${depName}" failed to install: ${result.error}`;
        return { success: false, error: ext.lastError };
      }
    }
  }

  try {
    // Register plugins
    if (ext.definition.plugins) {
      for (const plugin of ext.definition.plugins) {
        const pluginName = `${name}::${plugin.manifest.name}`;
        const namespacedPlugin = {
          ...plugin,
          manifest: { ...plugin.manifest, name: pluginName },
        };
        registerPlugin(namespacedPlugin);
        const loadResult = await loadPlugin(pluginName);
        if (!loadResult.success) {
          throw new Error(`Plugin "${pluginName}" failed: ${loadResult.error}`);
        }
        ext.registeredPlugins.push(pluginName);
      }
    }

    // Register tools
    if (ext.definition.tools) {
      for (const tool of ext.definition.tools) {
        const namespacedTool = { ...tool, name: `${name}::${tool.name}` };
        registerTool(namespacedTool);
        ext.registeredTools.push(namespacedTool.name);
      }
    }

    // Run onInstall hook
    if (ext.definition.onInstall) {
      await ext.definition.onInstall(mergedConfig);
    }

    // Run onActivate hook
    if (ext.definition.onActivate) {
      await ext.definition.onActivate();
    }

    ext.state = 'active';
    ext.installedAt = Date.now();
    ext.lastError = null;
    return { success: true };
  } catch (err) {
    // Rollback on failure
    for (const toolName of ext.registeredTools) {
      try { unregisterTool(toolName); } catch { /* best effort */ }
    }
    for (const pluginName of ext.registeredPlugins) {
      try { await unloadPlugin(pluginName, true); unregisterPlugin(pluginName); } catch { /* best effort */ }
    }
    ext.registeredPlugins = [];
    ext.registeredTools = [];

    ext.state = 'error';
    ext.lastError = err instanceof Error ? err.message : String(err);
    return { success: false, error: ext.lastError };
  }
}

export async function uninstallExtension(name: string, force = false): Promise<{ success: boolean; error?: string }> {
  const ext = extensions.get(name);
  if (!ext) return { success: false, error: `Extension "${name}" not found` };

  if (!force) {
    const dependents = getDependents(name).filter(d => extensions.get(d)?.state === 'active');
    if (dependents.length > 0) {
      return { success: false, error: `Cannot uninstall: active extensions depend on "${name}": ${dependents.join(', ')}` };
    }
  }

  try {
    if (ext.definition.onDeactivate) await ext.definition.onDeactivate();
    if (ext.definition.onUninstall) await ext.definition.onUninstall();
  } catch { /* best-effort */ }

  // Unregister tools and plugins
  for (const toolName of ext.registeredTools) {
    try { unregisterTool(toolName); } catch { /* */ }
  }
  for (const pluginName of ext.registeredPlugins) {
    try { await unloadPlugin(pluginName, true); unregisterPlugin(pluginName); } catch { /* */ }
  }

  ext.registeredPlugins = [];
  ext.registeredTools = [];
  ext.state = 'inactive';
  return { success: true };
}

export async function upgradeExtension(
  name: string,
  newDefinition: ExtensionDefinition
): Promise<ExtensionUpgradeResult> {
  const ext = extensions.get(name);
  if (!ext) return { success: false, fromVersion: '', toVersion: newDefinition.manifest.version, rollbackAvailable: false, error: 'Extension not found' };

  const fromVersion = ext.definition.manifest.version;
  const toVersion = newDefinition.manifest.version;

  // Save previous version for rollback
  ext.previousVersion = ext.definition;
  ext.state = 'upgrading';

  try {
    // Uninstall current version
    await uninstallExtension(name, true);

    // Install new version
    ext.definition = newDefinition;
    ext.state = 'registered';
    const result = await installExtension(name, newDefinition.config);

    if (!result.success) {
      throw new Error(result.error);
    }

    // Run upgrade hook
    if (newDefinition.onUpgrade) {
      await newDefinition.onUpgrade(fromVersion, toVersion);
    }

    return { success: true, fromVersion, toVersion, rollbackAvailable: true };
  } catch (err) {
    // Rollback to previous version
    if (ext.previousVersion) {
      ext.definition = ext.previousVersion;
      ext.state = 'registered';
      await installExtension(name, ext.previousVersion.config);
    }

    return {
      success: false,
      fromVersion,
      toVersion,
      rollbackAvailable: !!ext.previousVersion,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export function deactivateExtension(name: string): void {
  const ext = extensions.get(name);
  if (!ext) throw new Error(`Extension "${name}" not found`);
  ext.state = 'inactive';
}

export function activateExtension(name: string): void {
  const ext = extensions.get(name);
  if (!ext) throw new Error(`Extension "${name}" not found`);
  if (ext.state !== 'inactive') throw new Error(`Extension "${name}" is not inactive`);
  ext.state = 'active';
}

// ─── Query Helpers ────────────────────────────────────────────────────────────

export function getExtensionStatus(name: string): ExtensionStatus | undefined {
  const ext = extensions.get(name);
  if (!ext) return undefined;

  const configValid = ext.definition.manifest.configSchema
    ? validateConfig(ext.definition.config ?? {}, ext.definition.manifest.configSchema).valid
    : true;

  return {
    name: ext.definition.manifest.name,
    displayName: ext.definition.manifest.displayName,
    version: ext.definition.manifest.version,
    state: ext.state,
    category: ext.definition.manifest.category,
    installedAt: ext.installedAt,
    lastError: ext.lastError,
    pluginCount: ext.registeredPlugins.length,
    toolCount: ext.registeredTools.length,
    dependencies: ext.definition.manifest.compatibility.requiredExtensions ?? [],
    dependents: getDependents(name),
    configValid,
  };
}

export function listExtensions(filter?: {
  state?: ExtensionState;
  category?: ExtensionCategory;
}): ExtensionStatus[] {
  const results: ExtensionStatus[] = [];
  for (const [name, ext] of extensions) {
    if (filter?.state && ext.state !== filter.state) continue;
    if (filter?.category && ext.definition.manifest.category !== filter.category) continue;
    results.push(getExtensionStatus(name)!);
  }
  return results;
}

export function searchExtensions(query: string): ExtensionStatus[] {
  const lower = query.toLowerCase();
  const results: ExtensionStatus[] = [];
  for (const [name, ext] of extensions) {
    const manifest = ext.definition.manifest;
    if (
      manifest.name.toLowerCase().includes(lower) ||
      manifest.displayName.toLowerCase().includes(lower) ||
      manifest.description.toLowerCase().includes(lower) ||
      manifest.tags.some(t => t.toLowerCase().includes(lower))
    ) {
      results.push(getExtensionStatus(name)!);
    }
  }
  return results;
}

export function resetExtensionState(): void {
  extensions.clear();
}

// ─── Built-in Extension Templates ─────────────────────────────────────────────

export function createOllamaExtension(config: {
  baseUrl?: string;
  model?: string;
}): ExtensionDefinition {
  return {
    manifest: {
      name: 'ollama-provider',
      version: '1.0.0',
      displayName: 'Ollama Local AI',
      description: 'Run AI models locally via Ollama for code generation, analysis, and chat',
      author: 'Glassbooth',
      license: 'MIT',
      category: 'ai-provider',
      tags: ['ai', 'llm', 'local', 'ollama', 'free'],
      compatibility: { glassboothVersion: '>=2.0.0' },
      configSchema: [
        { name: 'baseUrl', type: 'string', required: false, description: 'Ollama API base URL', default: 'http://localhost:11434' },
        { name: 'model', type: 'string', required: false, description: 'Default model name', default: 'hermes3' },
      ],
    },
    config: {
      baseUrl: config.baseUrl ?? 'http://localhost:11434',
      model: config.model ?? 'hermes3',
    },
  };
}

export function createOpenRouterExtension(config: {
  apiKey: string;
  model?: string;
}): ExtensionDefinition {
  return {
    manifest: {
      name: 'openrouter-provider',
      version: '1.0.0',
      displayName: 'OpenRouter AI',
      description: 'Access 200+ AI models via OpenRouter including free options (DeepSeek, Llama, Qwen)',
      author: 'Glassbooth',
      license: 'MIT',
      category: 'ai-provider',
      tags: ['ai', 'llm', 'cloud', 'openrouter', 'multi-model'],
      compatibility: { glassboothVersion: '>=2.0.0' },
      configSchema: [
        { name: 'apiKey', type: 'secret', required: true, description: 'OpenRouter API key' },
        { name: 'model', type: 'string', required: false, description: 'Default model', default: 'deepseek/deepseek-r1:free' },
      ],
    },
    config: {
      apiKey: config.apiKey,
      model: config.model ?? 'deepseek/deepseek-r1:free',
    },
  };
}

export function createMonitoringExtension(): ExtensionDefinition {
  return {
    manifest: {
      name: 'glassbooth-monitoring',
      version: '1.0.0',
      displayName: 'Glassbooth Health Monitor',
      description: 'Real-time agent health monitoring, alerting, and performance telemetry',
      author: 'Glassbooth',
      license: 'MIT',
      category: 'monitoring',
      tags: ['monitoring', 'health', 'alerts', 'performance'],
      compatibility: { glassboothVersion: '>=2.0.0' },
      configSchema: [
        { name: 'healthCheckIntervalMs', type: 'number', required: false, description: 'Health check interval', default: 30000 },
        { name: 'alertWebhookUrl', type: 'string', required: false, description: 'Webhook URL for alerts' },
        { name: 'enableMetricsDashboard', type: 'boolean', required: false, description: 'Enable metrics endpoint', default: true },
      ],
    },
    config: {
      healthCheckIntervalMs: 30000,
      enableMetricsDashboard: true,
    },
  };
}
