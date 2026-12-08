# BULKHEAD

[![CI](https://github.com/Caveman410/bulkhead/actions/workflows/ci.yml/badge.svg)](https://github.com/Caveman410/bulkhead/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)
[![Zero Runtime Deps](https://img.shields.io/badge/runtime%20deps-0-brightgreen.svg)](./package.json)
[![Node.js >=20](https://img.shields.io/badge/node-%3E%3D20-blue.svg)](./package.json)

> **Compartmentalized security, cryptographic identity, RBAC, and fail-closed containment for autonomous TypeScript AI agents.**

In naval engineering, bulkheads seal a hull into watertight compartments so a breach in one section cannot sink the ship. **BULKHEAD** (`@bulkhead/agent-security`) applies the same containment principle to multi-agent TypeScript runtimes: every agent is cryptographically authenticated, restricted to an explicit capability manifest, bounded by rank-checked RBAC and multi-approver sign-offs, and automatically sealed off from the fleet if it trips violation thresholds.

- **Zero third-party runtime dependencies** — uses native Node.js 20+ primitives (`node:crypto`, `fetch`, `node:fs`, `node:child_process`).
- **Custom agent IDs + 6 functional presets** — bring any valid `AgentId` (`billing-bot`, `triage-agent`, etc.) or start immediately with the built-in `commander`, `ops`, `engineer`, `backend`, `design`, and `qa` presets.
- **Fail-closed containment** — suspended, terminated, or unverified agents are rejected across identity, policy, tool execution, orchestration, and inter-agent messaging.

---

## Install

```bash
npm install @bulkhead/agent-security
```

Set a signing secret (minimum 32 characters) before initializing agents:

```bash
export BULKHEAD_SECRET="$(node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))")"
```

---

## Quick Start

```ts
import {
  initializeAgent,
  verifyAgent,
  enforcePolicy,
  executeApproved,
  registerTool,
  executeTool,
  codeExecuteTool,
} from '@bulkhead/agent-security';

// 1. Issue HMAC-SHA256 signed identities (uses BULKHEAD_SECRET env var)
initializeAgent('commander');
initializeAgent('ops');
initializeAgent('backend');

console.log(verifyAgent('backend')); // { valid: true }

// 2. Enforce manifest policy
const readCheck = enforcePolicy('backend', 'query_database');
console.log(readCheck.allowed); // true

const dropCheck = enforcePolicy('backend', 'drop_database');
console.log(dropCheck.allowed);          // false
console.log(dropCheck.requiresApproval); // true (requires ['ops', 'commander'])

// 3. Execute restricted op only with full independent approval chain
const selfAttempt = executeApproved('backend', 'drop_database', 'backend');
console.log(selfAttempt.allowed); // false — self-approval is hard-blocked

const approved = executeApproved('backend', 'drop_database', ['ops', 'commander']);
console.log(approved.allowed); // true (cooldown & hourly limits still enforced)

// 4. Permission-gated tool execution with scrubbed subprocess env
registerTool(codeExecuteTool);
const result = await executeTool(
  'code_execute',
  { code: 'console.log(process.env.BULKHEAD_SECRET ?? "scrubbed")', language: 'javascript' },
  { agent: 'backend', operation: 'query_database', requestId: 'req-1' },
);
console.log(result.data); // { stdout: 'scrubbed\n', stderr: '', exitCode: 0 }
```

---

## Custom Agents

BULKHEAD does not lock you into fixed agent names. Register custom agent roles and manifests at runtime:

```ts
import {
  initializeAgent,
  registerRole,
  registerManifest,
  enforcePolicy,
} from '@bulkhead/agent-security';

registerRole({
  agent: 'billing-bot',
  title: 'Automated Billing Worker',
  level: 50,
  permissions: ['read', 'execute'],
  skills: [{ domain: 'api', proficiency: 'advanced', description: 'Stripe & invoice APIs' }],
  canApproveFor: [],
  reportsTo: 'ops',
  maxConcurrentTasks: 4,
});

registerManifest({
  agent: 'billing-bot',
  escalationTarget: 'ops',
  escalationStrategy: 'delegate',
  maxViolationsBeforeSuspend: 3,
  operations: [
    { name: 'fetch_invoice', category: 'core', description: 'Read invoices', requiresApproval: false },
    { name: 'issue_refund', category: 'dangerous', description: 'Refund customer charge', requiresApproval: true, approvalChain: ['ops', 'commander'], cooldownMs: 60_000 },
  ],
});

initializeAgent('billing-bot', { team: 'billing' });
enforcePolicy('billing-bot', 'fetch_invoice'); // { allowed: true, ... }
```

---

## Default Functional Presets

| Agent ID | Title | Level | Default Permissions | Reports To |
|---|---|---|---|---|
| `commander` | Orchestrator & Authority | 100 | `read`, `write`, `execute`, `delete`, `deploy`, `approve`, `admin`, `audit` | — |
| `ops` | DevOps & Release Lead | 80 | `read`, `write`, `execute`, `deploy`, `approve`, `audit` | `commander` |
| `engineer` | Application Engineer | 70 | `read`, `write`, `execute`, `approve` | `commander` |
| `backend` | Backend & Data Engineer | 70 | `read`, `write`, `execute` | `commander` |
| `design` | UX & Interface Designer | 60 | `read`, `write` | `engineer` |
| `qa` | Security & QA Auditor | 60 | `read`, `write`, `execute`, `audit` | `engineer` |

---

## Architecture & Subpath Exports

Import everything from `@bulkhead/agent-security` or pick individual modules:

| Subpath | Source | Responsibility |
|---|---|---|
| `@bulkhead/agent-security` | `src/index.ts` | Full barrel export + `resetAllState()` |
| `@bulkhead/agent-security/identity` | `src/core/agent_identity.ts` | Constant-time HMAC-SHA256 identity issuance, verification, mutual auth, TTL rotation, suspension/termination, audit trail |
| `@bulkhead/agent-security/manifest` | `src/core/agent_manifest.ts` | Capability manifests, multi-step independent approval chains, conflict-of-interest checks, cooldowns, hourly rate limits, authorized overrides, real auto-suspension |
| `@bulkhead/agent-security/roles` | `src/core/agent_roles.ts` | Hierarchical RBAC, downward-only delegation, rank-checked temporary grants, skill routing, workload tracking |
| `@bulkhead/agent-security/orchestrator` | `src/core/orchestrator.ts` | Sequential/parallel/pipeline/race/conditional workflows, explicit `task.approvedBy`, circuit breakers, mutually verified messaging, trace spans, checkpoints |
| `@bulkhead/agent-security/guard` | `src/core/tool_guard.ts` | Drop-in `createAgentGuard()` wrapper for MCP servers, OpenAI/Anthropic function calls, and Vercel AI SDK tools with async human-in-the-loop approval bridge |
| `@bulkhead/agent-security/tools` | `src/tools/index.ts` | Identity-, permission-, and schema-gated tool execution + 10 built-in tools with secret-scrubbed subprocesses and injectable `DatabaseAdapter` |
| `@bulkhead/agent-security/plugins` | `src/plugins/plugin_registry.ts` | Dynamic plugin lifecycle, dependency/conflict resolution, before/after/error hooks, auto-disable on repeated errors |
| `@bulkhead/agent-security/extensions` | `src/extensions/extension_manager.ts` | Versioned feature packs with config schema validation, dependency ordering, and automatic rollback on failed upgrades |
| `@bulkhead/agent-security/agents` | `src/agents/index.ts` | Production `RESTAgent` (auth strategies, retry, cache, rate limit, batching) and `CodexAgent` (multi-provider LLM + static code analyzer) |

---

## Drop-In MCP & AI SDK Tool Guard (5 Lines)

Wrap any existing MCP server tool, OpenAI/Anthropic function handler, or Vercel AI SDK `execute` callback without rewriting your agent stack:

```ts
import { initializeAgent, createAgentGuard } from '@bulkhead/agent-security';

initializeAgent('backend');

const guard = createAgentGuard({
  agent: 'backend',
  onApprovalRequired: async ({ operation, approvalChain }) => {
    // Wire to Slack, Discord, CLI prompt, or BULKHEAD Pro Control Deck
    return { approved: true, approvers: approvalChain };
  },
});

const safeTools = guard.wrapToolMap({
  query_database: async (sql: string) => ({ rows: [], sql }),
  drop_database: async (table: string) => ({ dropped: table }),
});

await safeTools.query_database('SELECT 1'); // allowed immediately
await safeTools.drop_database('sessions');  // pauses -> runs onApprovalRequired -> verified via executeApproved()
```

For MCP servers, use `guard.wrapMcpHandler('drop_database', handler)` to return structured `{ isError: true, content: [{ type: 'text', text: '[BULKHEAD:...] ...' }] }` responses instead of crashing the transport.

---

## Containment Guarantees

1. **No Self-Approval & Full Chain Verification** — `executeApproved()` rejects any requester attempting to approve its own operation, checks `detectConflictOfInterest()` across approvers, verifies every approver's active HMAC identity, requires *every* approver listed in `approvalChain`, and enforces cooldowns and hourly rate limits even on approved executions.
2. **Real Auto-Suspension Seals the Compartment** — Out-of-manifest attempts always log a `PolicyViolation` (even under `delegate` escalation). Reaching `maxViolationsBeforeSuspend` marks the agent policy-suspended **and** calls `suspendAgent()` in the identity layer, blocking all subsequent `enforcePolicy()`, `executeApproved()`, `executeTool()`, `createAgentGuard()`, and `verifyMutual()` calls until explicitly cleared and resumed.
3. **Authorized Overrides Only** — `grantOverride()` verifies the granter's active identity and requires either `admin` permission or `(granter !== target && hasPermission(granter, 'approve') && granterLevel > targetLevel)`. Unauthorized callers throw and record a violation.
4. **No Silent Orchestrator Auto-Approval** — `Orchestrator` never auto-approves restricted operations using `workflow.initiatedBy`; callers must explicitly pass `task.approvedBy`.
5. **Three-Gate Tool Execution** — `executeTool()` enforces `verifyAgent()`, `hasPermission()` for every `requiredPermissions` entry, and `validateInput()` before invoking any tool.
6. **Secret Scrubbing & Fail-Closed DB Tools** — Subprocess execution (`codeExecuteTool` and `CodexAgent`'s local CLI provider) uses `execFileSync` (no shell interpolation) with `buildScrubbedEnv()` stripping `BULKHEAD_SECRET` and common secret/token/password/API-key variables. `databaseQueryTool` and `databaseMutateTool` fail closed until a real `DatabaseAdapter` is injected via `setDatabaseAdapter()`.

---

## Security Scope & Non-Goals

BULKHEAD is an **in-process TypeScript security and containment library**, not an OS kernel or hardware sandbox:

- **In-process trust boundary:** Because state lives in Node.js memory, callers running arbitrary untrusted code in the same V8 isolate could bypass in-process guards unless isolated in a separate worker, container, or VM.
- **Subprocess execution (`code_execute`):** Scrubs sensitive environment variables, avoids shell interpolation, and enforces timeouts and buffer caps, **but is not an OS/container sandbox** — it does not restrict filesystem or network syscalls. Pair with containers, gVisor, Firecracker, or nsjail when executing untrusted code.
- **Persistence:** Identity registries, policy state, rate limits, and audit logs are in-memory by default in the MIT core.

---

## Need Persistent Audit Trails, Slack/Discord Approvals & a Control Deck UI?

The core `@bulkhead/agent-security` library is 100% free and MIT-licensed forever. If you want a ready-to-deploy self-hosted production starter kit on top of BULKHEAD, **BULKHEAD Pro Starter Kit** adds:

- **Self-Hosted Control Deck UI** — live fleet status, 1-click **Seal Compartment** kill-switch, and 1-click **Approve / Deny** queue streamed via SSE
- **Signed Slack, Discord & Webhook Approvals** — pause high-risk tool calls mid-flight and resume via HMAC-signed one-time action links
- **Persistent SQLite Audit & Containment Store** — survives restarts, re-seals suspended agents on boot, and exports JSON/CSV compliance trails
- **Copy-Paste MCP & AI SDK Examples + Docker Deployment**

---

## Development

```bash
npm install
npm run typecheck
npm run build
npm test
```

## License

MIT — Copyright (c) 2026 Christopher S. Cave
