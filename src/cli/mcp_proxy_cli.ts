#!/usr/bin/env node
/**
 * Glassbooth Transparent MCP Stdio Proxy CLI (`glassbooth-mcp-proxy`)
 *
 * Wraps any third-party MCP stdio server in Claude Desktop, Cursor, Claude Code,
 * or Codex CLI with zero changes to the server itself:
 *
 *   GLASSBOOTH_SECRET=... glassbooth-mcp-proxy --policy ./policy.json -- npx -y @modelcontextprotocol/server-postgres
 */

import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import type { McpProxyMode, McpProxyPolicyConfig } from '../core/mcp_proxy.js';
import { normalizeMcpProxyMode, parseMcpToolLockfile, spawnMcpStdioProxy } from '../core/mcp_proxy.js';

function loadEnvFile(filePath: string): void {
  const abs = resolve(filePath);
  if (!existsSync(abs)) {
    throw new Error(`--env-file not found: ${abs}`);
  }
  const lines = readFileSync(abs, 'utf8').split(/\r?\n/);
  for (const rawLine of lines) {
    let line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    if (line.startsWith('export ')) {
      line = line.slice('export '.length).trim();
    }
    const eq = line.indexOf('=');
    if (eq <= 0) continue;
    const key = line.slice(0, eq).trim();
    let val = line.slice(eq + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    } else {
      const commentIdx = val.indexOf(' #');
      if (commentIdx >= 0) {
        val = val.slice(0, commentIdx).trim();
      }
    }
    if (process.env[key] === undefined) {
      process.env[key] = val;
    }
  }
}

function printUsage(): void {
  process.stderr.write(
    [
      'Usage:',
      '  glassbooth-mcp-proxy --policy <policy.json> [--env-file <.env>] [--mode enforce|watch|audit] [--emit-policy <out.json>] [--lockfile <tools.lock.json>] [--emit-lockfile <tools.lock.json>] -- <mcp-server-cmd> [args...]',
      '',
      'Flags:',
      '  --policy, -p <file>          Path to MCP proxy policy JSON',
      '  --env-file <file>            Load GLASSBOOTH_SECRET and other vars from a .env file (avoids secrets in IDE JSON)',
      '  --mode enforce|watch|audit   "enforce" (Armed Booth, default) blocks violations; "watch" / "audit" (Clear Glass: OBSERVE ONLY — NOT BLOCKING) logs audit_would_block',
      '  --emit-policy <file>         Write a discovered starter policy JSON on exit based on observed tool calls',
      '  --lockfile <file>            Verify tools/list & tools/call against pinned SHA-256 definitions (fail-closed)',
      '  --emit-lockfile <file>       Write verified SHA-256 tool lockfile JSON on exit for future enforcement',
      '',
      'Required environment (or via --env-file):',
      '  GLASSBOOTH_SECRET   HMAC-SHA256 signing secret (min 32 characters)',
      '',
      'Example policy.json:',
      '  {',
      '    "agent": "backend",',
      '    "defaultAction": "deny",',
      '    "allow": ["read_*", "list_*", "query_*"],',
      '    "requireApproval": ["delete_*", "drop_*"],',
      '    "deny": ["exec_shell"],',
      '    "budget": { "maxCallsPerMinute": 30, "maxConsecutiveIdenticalCalls": 5 }',
      '  }',
      '',
    ].join('\n')
  );
}

function main(): void {
  const argv = process.argv.slice(2);
  const sepIdx = argv.indexOf('--');

  if (argv.includes('--help') || argv.includes('-h') || sepIdx < 0) {
    printUsage();
    process.exit(argv.includes('--help') || argv.includes('-h') ? 0 : 1);
  }

  const proxyArgs = argv.slice(0, sepIdx);
  const cmdArgs = argv.slice(sepIdx + 1);
  if (cmdArgs.length === 0) {
    process.stderr.write('[GLASSBOOTH] Missing downstream MCP server command after "--".\n');
    printUsage();
    process.exit(1);
  }

  let policyPath = '';
  let envFilePath = '';
  let emitPolicyPath = '';
  let lockfilePath = '';
  let emitLockfilePath = '';
  let modeOverride: McpProxyMode | undefined;

  for (let i = 0; i < proxyArgs.length; i++) {
    const flag = proxyArgs[i];
    if ((flag === '--policy' || flag === '-p') && proxyArgs[i + 1]) {
      policyPath = proxyArgs[++i];
    } else if (flag === '--env-file' && proxyArgs[i + 1]) {
      envFilePath = proxyArgs[++i];
    } else if (flag === '--emit-policy' && proxyArgs[i + 1]) {
      emitPolicyPath = proxyArgs[++i];
    } else if (flag === '--lockfile' && proxyArgs[i + 1]) {
      lockfilePath = proxyArgs[++i];
    } else if (flag === '--emit-lockfile' && proxyArgs[i + 1]) {
      emitLockfilePath = proxyArgs[++i];
    } else if (flag === '--mode' && proxyArgs[i + 1]) {
      const m = proxyArgs[++i];
      if (m !== 'enforce' && m !== 'audit' && m !== 'watch') {
        process.stderr.write(`[GLASSBOOTH] Invalid --mode "${m}". Must be "enforce", "watch", or "audit".\n`);
        process.exit(1);
      }
      modeOverride = m;
    }
  }

  if (envFilePath) {
    loadEnvFile(envFilePath);
  }

  if (!policyPath) {
    process.stderr.write('[GLASSBOOTH] Missing --policy <policy.json> flag.\n');
    printUsage();
    process.exit(1);
  }

  const policy = JSON.parse(readFileSync(resolve(policyPath), 'utf8')) as McpProxyPolicyConfig;
  if (lockfilePath) {
    const absLock = resolve(lockfilePath);
    if (!existsSync(absLock)) {
      process.stderr.write(`[GLASSBOOTH] --lockfile not found: ${absLock}\n`);
      process.exit(1);
    }
    const lockfile = parseMcpToolLockfile(readFileSync(absLock, 'utf8'));
    policy.toolPinning = {
      ...policy.toolPinning,
      pinnedTools: lockfile.tools,
      quarantineNewTools: policy.toolPinning?.quarantineNewTools ?? true,
    };
  }

  const effectiveMode = normalizeMcpProxyMode(modeOverride ?? policy.mode);
  if (effectiveMode === 'audit') {
    process.stderr.write('[GLASSBOOTH] Clear Glass mode active (OBSERVE ONLY — NOT BLOCKING)\n');
  }

  const [command, ...args] = cmdArgs;

  const proxy = spawnMcpStdioProxy({
    command,
    args,
    policy,
    mode: modeOverride,
    onAudit: ev => {
      process.stderr.write(
        `[GLASSBOOTH:${ev.outcome.toUpperCase()}] agent=${ev.agent} tool=${ev.operation} reason="${ev.reason}"\n`
      );
    },
  });

  let emitted = false;
  const flushArtifacts = (): void => {
    if (emitted) return;
    emitted = true;
    if (emitPolicyPath) {
      try {
        const discovered = proxy.engine.buildDiscoveredPolicy();
        writeFileSync(resolve(emitPolicyPath), JSON.stringify(discovered, null, 2) + '\n', 'utf8');
        process.stderr.write(
          `[GLASSBOOTH] Wrote discovered policy (${proxy.engine.getObservedTools().length} tools observed) to ${resolve(emitPolicyPath)}\n`
        );
      } catch (err) {
        process.stderr.write(`[GLASSBOOTH] Failed to emit policy: ${err instanceof Error ? err.message : String(err)}\n`);
      }
    }
    if (emitLockfilePath) {
      try {
        const lockfile = proxy.engine.buildToolLockfile();
        writeFileSync(resolve(emitLockfilePath), JSON.stringify(lockfile, null, 2) + '\n', 'utf8');
        process.stderr.write(
          `[GLASSBOOTH] Wrote SHA-256 tool lockfile (${Object.keys(lockfile.tools).length} pinned tools) to ${resolve(emitLockfilePath)}\n`
        );
      } catch (err) {
        process.stderr.write(`[GLASSBOOTH] Failed to emit lockfile: ${err instanceof Error ? err.message : String(err)}\n`);
      }
    }
  };

  proxy.child.on('exit', code => {
    flushArtifacts();
    process.exit(code ?? 0);
  });

  process.on('SIGINT', () => {
    flushArtifacts();
    proxy.stop();
    process.exit(0);
  });
  process.on('SIGTERM', () => {
    flushArtifacts();
    proxy.stop();
    process.exit(0);
  });
}

main();
