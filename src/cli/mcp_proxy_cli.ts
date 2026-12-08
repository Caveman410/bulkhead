#!/usr/bin/env node
/**
 * BULKHEAD Transparent MCP Stdio Proxy CLI (`bulkhead-mcp-proxy`)
 *
 * Wraps any third-party MCP stdio server in Claude Desktop, Cursor, Claude Code,
 * or Codex CLI with zero changes to the server itself:
 *
 *   BULKHEAD_SECRET=... bulkhead-mcp-proxy --policy ./policy.json -- npx -y @modelcontextprotocol/server-postgres
 */

import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import type { McpProxyPolicyConfig } from '../core/mcp_proxy.js';
import { spawnMcpStdioProxy } from '../core/mcp_proxy.js';

function printUsage(): void {
  process.stderr.write(
    [
      'Usage:',
      '  bulkhead-mcp-proxy --policy <policy.json> -- <mcp-server-cmd> [args...]',
      '',
      'Required environment:',
      '  BULKHEAD_SECRET   HMAC-SHA256 signing secret (min 32 characters)',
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
    process.stderr.write('[BULKHEAD] Missing downstream MCP server command after "--".\n');
    printUsage();
    process.exit(1);
  }

  let policyPath = '';
  for (let i = 0; i < proxyArgs.length; i++) {
    if ((proxyArgs[i] === '--policy' || proxyArgs[i] === '-p') && proxyArgs[i + 1]) {
      policyPath = proxyArgs[++i];
    }
  }

  if (!policyPath) {
    process.stderr.write('[BULKHEAD] Missing --policy <policy.json> flag.\n');
    printUsage();
    process.exit(1);
  }

  const policy = JSON.parse(readFileSync(resolve(policyPath), 'utf8')) as McpProxyPolicyConfig;
  const [command, ...args] = cmdArgs;

  const proxy = spawnMcpStdioProxy({
    command,
    args,
    policy,
    onAudit: ev => {
      process.stderr.write(
        `[BULKHEAD:${ev.outcome.toUpperCase()}] agent=${ev.agent} tool=${ev.operation} reason="${ev.reason}"\n`
      );
    },
  });

  proxy.child.on('exit', code => {
    process.exit(code ?? 0);
  });

  process.on('SIGINT', () => {
    proxy.stop();
    process.exit(0);
  });
  process.on('SIGTERM', () => {
    proxy.stop();
    process.exit(0);
  });
}

main();
