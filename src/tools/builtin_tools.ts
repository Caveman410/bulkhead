/**
 * Glassbooth Built-in Tools
 *
 * Standard tool definitions with secret-scrubbed subprocess execution and
 * pluggable database adapters (failing closed if no DB driver is configured).
 */

import { randomUUID } from 'node:crypto';
import type { ToolDefinition, ToolContext } from './tool_registry.js';

// ─── Secret Scrubber for Subprocesses ─────────────────────────────────────────

const SENSITIVE_ENV_PATTERN =
  /(SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|APIKEY|PRIVATE_KEY|CREDENTIAL|AUTH|DATABASE_URL|CONNECTION_STRING|WEBHOOK_URL)/i;

/**
 * Return a copy of `sourceEnv` with host secrets scrubbed, then merge explicit
 * non-secret overrides if provided. Prevents host credentials (including
 * GLASSBOOTH_SECRET and GLASSBOOTH_* tokens/secrets) from leaking into child processes.
 */
export function buildScrubbedEnv(
  sourceEnv: NodeJS.ProcessEnv = process.env,
  extraEnv?: Record<string, string>
): Record<string, string> {
  const clean: Record<string, string> = {};
  for (const [key, value] of Object.entries(sourceEnv)) {
    if (value === undefined) continue;
    if (SENSITIVE_ENV_PATTERN.test(key)) continue;
    if (/^GLASSBOOTH_/i.test(key)) continue;
    clean[key] = value;
  }
  if (extraEnv) {
    for (const [key, value] of Object.entries(extraEnv)) {
      if (key === 'GLASSBOOTH_SECRET' || /^GLASSBOOTH_.*(SECRET|TOKEN|KEY|PASSWORD|AUTH)/i.test(key)) continue;
      clean[key] = value;
    }
  }
  return clean;
}

// ─── HTTP Tools ───────────────────────────────────────────────────────────────

export interface HttpRequestInput {
  url: string;
  method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE' | 'HEAD' | 'OPTIONS';
  headers?: Record<string, string>;
  body?: unknown;
  timeout?: number;
  followRedirects?: boolean;
}

export interface HttpResponse {
  status: number;
  statusText: string;
  headers: Record<string, string>;
  body: unknown;
  durationMs: number;
}

export const httpRequestTool: ToolDefinition<HttpRequestInput, HttpResponse> = {
  name: 'http_request',
  version: '1.0.0',
  category: 'http',
  description: 'Make HTTP requests to external APIs with configurable method, headers, body, and timeout',
  parameters: [
    { name: 'url', type: 'string', required: true, description: 'Target URL', pattern: '^https?://' },
    { name: 'method', type: 'string', required: true, description: 'HTTP method', enum: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'] },
    { name: 'headers', type: 'object', required: false, description: 'Request headers' },
    { name: 'body', type: 'object', required: false, description: 'Request body (JSON)' },
    { name: 'timeout', type: 'number', required: false, description: 'Request timeout in ms', default: 30000 },
    { name: 'followRedirects', type: 'boolean', required: false, description: 'Follow HTTP redirects', default: true },
  ],
  requiredPermissions: ['execute'],
  timeout: 60_000,
  retryable: true,
  maxRetries: 3,
  execute: async (input: HttpRequestInput, _context: ToolContext): Promise<HttpResponse> => {
    const start = Date.now();
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), input.timeout ?? 30000);

    try {
      const response = await fetch(input.url, {
        method: input.method,
        headers: {
          'Content-Type': 'application/json',
          'User-Agent': 'Glassbooth-Agent/2.0',
          ...input.headers,
        },
        body: input.body ? JSON.stringify(input.body) : undefined,
        signal: controller.signal,
        redirect: input.followRedirects !== false ? 'follow' : 'manual',
      });

      const responseHeaders: Record<string, string> = {};
      response.headers.forEach((value, key) => { responseHeaders[key] = value; });

      let body: unknown;
      const contentType = response.headers.get('content-type') ?? '';
      if (contentType.includes('application/json')) {
        body = await response.json();
      } else {
        body = await response.text();
      }

      return {
        status: response.status,
        statusText: response.statusText,
        headers: responseHeaders,
        body,
        durationMs: Date.now() - start,
      };
    } finally {
      clearTimeout(timeoutId);
    }
  },
};

// ─── Pluggable Database Tools ─────────────────────────────────────────────────

export interface QueryInput {
  query: string;
  params?: unknown[];
  database?: string;
  timeout?: number;
}

export interface QueryResult {
  rows: Record<string, unknown>[];
  rowCount: number;
  fields: string[];
  durationMs: number;
}

export interface DatabaseAdapter {
  query: (input: QueryInput) => Promise<Omit<QueryResult, 'durationMs'>>;
  mutate: (input: QueryInput) => Promise<{ affectedRows: number }>;
}

let databaseAdapter: DatabaseAdapter | null = null;

/** Inject a real database driver adapter (pg, mysql2, better-sqlite3, etc.). */
export function setDatabaseAdapter(adapter: DatabaseAdapter | null): void {
  databaseAdapter = adapter;
}

export const databaseQueryTool: ToolDefinition<QueryInput, QueryResult> = {
  name: 'database_query',
  version: '1.0.0',
  category: 'database',
  description: 'Execute parameterized read queries via an injected DatabaseAdapter (fails closed when unconfigured)',
  parameters: [
    { name: 'query', type: 'string', required: true, description: 'SQL query (parameterized)' },
    { name: 'params', type: 'array', required: false, description: 'Query parameters' },
    { name: 'database', type: 'string', required: false, description: 'Target database name' },
    { name: 'timeout', type: 'number', required: false, description: 'Query timeout in ms', default: 30000 },
  ],
  requiredPermissions: ['read'],
  timeout: 60_000,
  retryable: true,
  maxRetries: 2,
  execute: async (input: QueryInput, _context: ToolContext): Promise<QueryResult> => {
    if (!databaseAdapter) {
      throw new Error('No database adapter configured — call setDatabaseAdapter() before running database_query');
    }
    const start = Date.now();
    const res = await databaseAdapter.query(input);
    return { ...res, durationMs: Date.now() - start };
  },
};

export const databaseMutateTool: ToolDefinition<QueryInput, { affectedRows: number; durationMs: number }> = {
  name: 'database_mutate',
  version: '1.0.0',
  category: 'database',
  description: 'Execute parameterized INSERT/UPDATE/DELETE queries via an injected DatabaseAdapter',
  parameters: [
    { name: 'query', type: 'string', required: true, description: 'SQL mutation query (parameterized)' },
    { name: 'params', type: 'array', required: false, description: 'Query parameters' },
    { name: 'database', type: 'string', required: false, description: 'Target database name' },
  ],
  requiredPermissions: ['write'],
  timeout: 30_000,
  retryable: false,
  maxRetries: 0,
  execute: async (input: QueryInput, _context: ToolContext) => {
    if (!databaseAdapter) {
      throw new Error('No database adapter configured — call setDatabaseAdapter() before running database_mutate');
    }
    const start = Date.now();
    const res = await databaseAdapter.mutate(input);
    return { affectedRows: res.affectedRows, durationMs: Date.now() - start };
  },
};

// ─── Filesystem Tools ─────────────────────────────────────────────────────────

export interface FileReadInput {
  path: string;
  encoding?: 'utf8' | 'base64' | 'binary';
}

export interface FileWriteInput {
  path: string;
  content: string;
  encoding?: 'utf8' | 'base64';
  createDirectories?: boolean;
}

export const fileReadTool: ToolDefinition<FileReadInput, { content: string; size: number }> = {
  name: 'file_read',
  version: '1.0.0',
  category: 'filesystem',
  description: 'Read file contents with encoding support',
  parameters: [
    { name: 'path', type: 'string', required: true, description: 'File path to read' },
    { name: 'encoding', type: 'string', required: false, description: 'File encoding', enum: ['utf8', 'base64', 'binary'], default: 'utf8' },
  ],
  requiredPermissions: ['read'],
  timeout: 10_000,
  retryable: false,
  maxRetries: 0,
  execute: async (input: FileReadInput, _context: ToolContext) => {
    const { readFile, stat } = await import('fs/promises');
    const content = await readFile(input.path, { encoding: (input.encoding ?? 'utf8') as BufferEncoding });
    const stats = await stat(input.path);
    return { content: content.toString(), size: stats.size };
  },
};

export const fileWriteTool: ToolDefinition<FileWriteInput, { path: string; bytesWritten: number }> = {
  name: 'file_write',
  version: '1.0.0',
  category: 'filesystem',
  description: 'Write content to a file, optionally creating parent directories',
  parameters: [
    { name: 'path', type: 'string', required: true, description: 'File path to write' },
    { name: 'content', type: 'string', required: true, description: 'Content to write' },
    { name: 'encoding', type: 'string', required: false, description: 'File encoding', enum: ['utf8', 'base64'], default: 'utf8' },
    { name: 'createDirectories', type: 'boolean', required: false, description: 'Create parent dirs if missing', default: true },
  ],
  requiredPermissions: ['write'],
  timeout: 10_000,
  retryable: false,
  maxRetries: 0,
  execute: async (input: FileWriteInput, _context: ToolContext) => {
    const { writeFile, mkdir } = await import('fs/promises');
    const { dirname } = await import('path');
    if (input.createDirectories !== false) {
      await mkdir(dirname(input.path), { recursive: true });
    }
    const buffer = Buffer.from(input.content, (input.encoding ?? 'utf8') as BufferEncoding);
    await writeFile(input.path, buffer);
    return { path: input.path, bytesWritten: buffer.length };
  },
};

// ─── Code Execution Tool (Subprocess with Secret Scrubbing) ───────────────────

export interface CodeExecInput {
  code: string;
  language: 'typescript' | 'javascript';
  timeout?: number;
  env?: Record<string, string>;
}

export interface CodeExecResult {
  stdout: string;
  stderr: string;
  exitCode: number;
  durationMs: number;
}

export const codeExecuteTool: ToolDefinition<CodeExecInput, CodeExecResult> = {
  name: 'code_execute',
  version: '1.0.0',
  category: 'code',
  description: 'Execute JS/TS in a child subprocess with host secrets scrubbed (not an OS/VM sandbox)',
  parameters: [
    { name: 'code', type: 'string', required: true, description: 'Code to execute' },
    { name: 'language', type: 'string', required: true, description: 'Programming language', enum: ['typescript', 'javascript'] },
    { name: 'timeout', type: 'number', required: false, description: 'Execution timeout in ms', default: 30000 },
    { name: 'env', type: 'object', required: false, description: 'Non-secret environment variables' },
  ],
  requiredPermissions: ['execute'],
  timeout: 60_000,
  retryable: false,
  maxRetries: 0,
  execute: async (input: CodeExecInput, _context: ToolContext): Promise<CodeExecResult> => {
    const { execFileSync } = await import('child_process');
    const { writeFileSync, unlinkSync } = await import('fs');
    const { join } = await import('path');
    const { tmpdir } = await import('os');

    const ext = input.language === 'typescript' ? '.ts' : '.js';
    const tmpFile = join(tmpdir(), `glassbooth-exec-${randomUUID()}${ext}`);
    const start = Date.now();

    try {
      writeFileSync(tmpFile, input.code, { mode: 0o600 });
      const bin = input.language === 'typescript' ? 'npx' : process.execPath;
      const args = input.language === 'typescript' ? ['tsx', tmpFile] : [tmpFile];
      const stdout = execFileSync(bin, args, {
        timeout: input.timeout ?? 30000,
        encoding: 'utf8',
        env: buildScrubbedEnv(process.env, input.env),
        maxBuffer: 10 * 1024 * 1024,
      });
      return { stdout, stderr: '', exitCode: 0, durationMs: Date.now() - start };
    } catch (err: unknown) {
      const e = err as { stdout?: string; stderr?: string; status?: number };
      return {
        stdout: e.stdout ?? '',
        stderr: e.stderr ?? String(err),
        exitCode: e.status ?? 1,
        durationMs: Date.now() - start,
      };
    } finally {
      try { unlinkSync(tmpFile); } catch { /* best effort */ }
    }
  },
};

// ─── Search / Transform Tools ─────────────────────────────────────────────────

export const jsonTransformTool: ToolDefinition<{ data: unknown; jmesPath: string }, unknown> = {
  name: 'json_transform',
  version: '1.0.0',
  category: 'transform',
  description: 'Extract nested values from JSON objects via dot-path notation',
  parameters: [
    { name: 'data', type: 'object', required: true, description: 'JSON data to transform' },
    { name: 'jmesPath', type: 'string', required: true, description: 'Dot-separated path expression' },
  ],
  requiredPermissions: ['read'],
  timeout: 5_000,
  retryable: false,
  maxRetries: 0,
  execute: async (input, _context) => {
    const { data, jmesPath } = input;
    const parts = jmesPath.split('.');
    let current: unknown = data;
    for (const part of parts) {
      if (part === '__proto__' || part === 'constructor' || part === 'prototype') {
        throw new Error(`Disallowed property path segment: "${part}"`);
      }
      if (current === null || current === undefined) return null;
      current = (current as Record<string, unknown>)[part];
    }
    return current;
  },
};

export const schemaValidateTool: ToolDefinition<{ data: unknown; schema: Record<string, unknown> }, { valid: boolean; errors: string[] }> = {
  name: 'schema_validate',
  version: '1.0.0',
  category: 'validate',
  description: 'Validate data against a lightweight JSON Schema definition',
  parameters: [
    { name: 'data', type: 'object', required: true, description: 'Data to validate' },
    { name: 'schema', type: 'object', required: true, description: 'Schema definition' },
  ],
  requiredPermissions: ['read'],
  timeout: 5_000,
  retryable: false,
  maxRetries: 0,
  execute: async (input, _context) => {
    const errors: string[] = [];
    const { data, schema } = input;

    if (schema.type && typeof data !== schema.type) {
      errors.push(`Expected type ${schema.type as string}, got ${typeof data}`);
    }

    if (schema.required && Array.isArray(schema.required) && typeof data === 'object' && data !== null) {
      for (const field of schema.required as string[]) {
        if (!(field in (data as Record<string, unknown>))) {
          errors.push(`Missing required field: ${field}`);
        }
      }
    }

    return { valid: errors.length === 0, errors };
  },
};

// ─── Notification Tools ───────────────────────────────────────────────────────

export interface NotifyInput {
  channel: 'log' | 'webhook' | 'console';
  level: 'info' | 'warn' | 'error' | 'debug';
  message: string;
  data?: Record<string, unknown>;
  webhookUrl?: string;
}

export const notifyTool: ToolDefinition<NotifyInput, { delivered: boolean; channel: string }> = {
  name: 'notify',
  version: '1.0.0',
  category: 'notify',
  description: 'Send notifications via log, console, or webhook',
  parameters: [
    { name: 'channel', type: 'string', required: true, description: 'Notification channel', enum: ['log', 'webhook', 'console'] },
    { name: 'level', type: 'string', required: true, description: 'Log level', enum: ['info', 'warn', 'error', 'debug'] },
    { name: 'message', type: 'string', required: true, description: 'Notification message' },
    { name: 'data', type: 'object', required: false, description: 'Additional data payload' },
    { name: 'webhookUrl', type: 'string', required: false, description: 'Webhook URL (for webhook channel)' },
  ],
  requiredPermissions: ['execute'],
  timeout: 10_000,
  retryable: true,
  maxRetries: 2,
  execute: async (input: NotifyInput, context: ToolContext) => {
    const prefix = `[${input.level.toUpperCase()}] [${context.agent}]`;

    switch (input.channel) {
      case 'console':
        console[input.level === 'error' ? 'error' : input.level === 'warn' ? 'warn' : 'log'](
          `${prefix} ${input.message}`, input.data ?? ''
        );
        return { delivered: true, channel: 'console' };

      case 'webhook': {
        if (!input.webhookUrl) throw new Error('webhookUrl required for webhook channel');
        if (!/^https?:\/\//i.test(input.webhookUrl)) {
          throw new Error('webhookUrl must use http:// or https://');
        }
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 10_000);
        try {
          const res = await fetch(input.webhookUrl, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ level: input.level, message: input.message, agent: context.agent, data: input.data }),
            redirect: 'error',
            signal: controller.signal,
          });
          await res.body?.cancel().catch(() => {});
          if (!res.ok) throw new Error(`Webhook delivery failed with HTTP ${res.status}`);
        } finally {
          clearTimeout(timer);
        }
        return { delivered: true, channel: 'webhook' };
      }

      case 'log':
      default:
        console.log(`${prefix} ${input.message}`);
        return { delivered: true, channel: 'log' };
    }
  },
};

// ─── Cache Tools ──────────────────────────────────────────────────────────────

const memoryCache = new Map<string, { value: unknown; expiresAt: number }>();

export const cacheGetTool: ToolDefinition<{ key: string }, { hit: boolean; value: unknown }> = {
  name: 'cache_get',
  version: '1.0.0',
  category: 'cache',
  description: 'Retrieve a value from the in-memory cache',
  parameters: [
    { name: 'key', type: 'string', required: true, description: 'Cache key' },
  ],
  requiredPermissions: ['read'],
  timeout: 1_000,
  retryable: false,
  maxRetries: 0,
  execute: async (input) => {
    const entry = memoryCache.get(input.key);
    if (!entry) return { hit: false, value: null };
    if (Date.now() > entry.expiresAt) {
      memoryCache.delete(input.key);
      return { hit: false, value: null };
    }
    return { hit: true, value: entry.value };
  },
};

export const cacheSetTool: ToolDefinition<{ key: string; value: unknown; ttlMs?: number }, { stored: boolean }> = {
  name: 'cache_set',
  version: '1.0.0',
  category: 'cache',
  description: 'Store a value in the in-memory cache with optional TTL',
  parameters: [
    { name: 'key', type: 'string', required: true, description: 'Cache key' },
    { name: 'value', type: 'object', required: true, description: 'Value to cache' },
    { name: 'ttlMs', type: 'number', required: false, description: 'Time-to-live in ms', default: 300000 },
  ],
  requiredPermissions: ['write'],
  timeout: 1_000,
  retryable: false,
  maxRetries: 0,
  execute: async (input) => {
    memoryCache.set(input.key, {
      value: input.value,
      expiresAt: Date.now() + (input.ttlMs ?? 300_000),
    });
    return { stored: true };
  },
};

// ─── Monitoring Tools ─────────────────────────────────────────────────────────

export const healthCheckTool: ToolDefinition<{ url: string; expectedStatus?: number }, { healthy: boolean; status: number; latencyMs: number }> = {
  name: 'health_check',
  version: '1.0.0',
  category: 'monitoring',
  description: 'Check the health of an HTTP endpoint',
  parameters: [
    { name: 'url', type: 'string', required: true, description: 'URL to health-check', pattern: '^https?://' },
    { name: 'expectedStatus', type: 'number', required: false, description: 'Expected HTTP status code', default: 200 },
  ],
  requiredPermissions: ['read'],
  timeout: 10_000,
  retryable: true,
  maxRetries: 2,
  execute: async (input) => {
    const start = Date.now();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10_000);
    try {
      const response = await fetch(input.url, { method: 'GET', signal: controller.signal });
      await response.body?.cancel().catch(() => {});
      const latency = Date.now() - start;
      const expectedStatus = input.expectedStatus ?? 200;
      return { healthy: response.status === expectedStatus, status: response.status, latencyMs: latency };
    } catch {
      return { healthy: false, status: 0, latencyMs: Date.now() - start };
    } finally {
      clearTimeout(timer);
    }
  },
};

// ─── Export All Built-in Tools ─────────────────────────────────────────────────

export const ALL_BUILTIN_TOOLS: ToolDefinition[] = [
  httpRequestTool,
  databaseQueryTool,
  databaseMutateTool,
  fileReadTool,
  fileWriteTool,
  codeExecuteTool,
  jsonTransformTool,
  schemaValidateTool,
  notifyTool,
  cacheGetTool,
  cacheSetTool,
  healthCheckTool,
];
