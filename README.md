# Glassbooth Core (`@glassbooth/core`)

[![CI](https://github.com/Caveman410/glassbooth/actions/workflows/ci.yml/badge.svg)](https://github.com/Caveman410/glassbooth/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)
[![Zero Runtime Deps](https://img.shields.io/badge/runtime%20deps-0-brightgreen.svg)](./package.json)
[![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22-blue.svg)](./package.json)

> **See every tool call. Stop every bad one. Transparent defense-in-depth containment, cryptographic identity, RBAC, and fail-closed MCP proxying for autonomous TypeScript AI agents.**

**Glassbooth** (`@glassbooth/core` v2.0.0) puts every autonomous agent inside a clear, observable booth: every agent is cryptographically authenticated, restricted to an explicit capability manifest, bounded by rank-checked RBAC and multi-approver sign-offs, and automatically sealed off from the fleet if it trips violation or runaway-budget thresholds.

- **Zero third-party runtime dependencies** — uses native Node.js 22+ LTS primitives (`node:crypto`, `fetch`, `node:fs`, `node:child_process`).
- **Clear Glass (`--mode watch` / `--mode audit`) & Armed Booth (`--mode enforce`)** — start in Clear Glass mode (`OBSERVE ONLY — NOT BLOCKING`) to discover tools and pin SHA-256 definitions, then flip to Armed Booth to enforce policies fail-closed.
- **Custom agent IDs + 6 functional presets** — bring any valid `AgentId` (`billing-bot`, `triage-agent`, etc.) or start immediately with the built-in `commander`, `ops`, `engineer`, `backend`, `design`, and `qa` presets.
- **Fail-closed containment** — suspended, terminated, or unverified agents are rejected across identity, policy, tool execution, orchestration, and inter-agent messaging.

---

## Install

```bash
npm install github:Caveman410/glassbooth
```

Set a signing secret (minimum 32 characters) before initializing agents:

```bash
export GLASSBOOTH_SECRET="$(node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))")"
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
} from '@glassbooth/core';

// 1. Issue HMAC-SHA256 signed identities (uses GLASSBOOTH_SECRET env var)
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
  { code: 'console.log(process.env.GLASSBOOTH_SECRET ?? "scrubbed")', language: 'javascript' },
  { agent: 'backend', requestId: 'req-1', startedAt: Date.now() },
);
console.log(result.data); // { stdout: 'scrubbed\n', stderr: '', exitCode: 0 }
```

---

## Custom Agents

Glassbooth does not lock you into fixed agent names. Register custom agent roles and manifests at runtime:

```ts
import {
  initializeAgent,
  registerRole,
  registerManifest,
  enforcePolicy,
} from '@glassbooth/core';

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

Import everything from `@glassbooth/core` or pick individual modules:

| Subpath | Source | Responsibility |
|---|---|---|
| `@glassbooth/core` | `src/index.ts` | Full barrel export + `resetAllState()` |
| `@glassbooth/core/identity` | `src/core/agent_identity.ts` | Constant-time HMAC-SHA256 identity issuance, verification, mutual auth, TTL rotation, suspension/termination, audit trail |
| `@glassbooth/core/manifest` | `src/core/agent_manifest.ts` | Capability manifests, multi-step independent approval chains, conflict-of-interest checks, cooldowns, hourly rate limits, authorized overrides, real auto-suspension |
| `@glassbooth/core/roles` | `src/core/agent_roles.ts` | Hierarchical RBAC, downward-only delegation, rank-checked temporary grants, skill routing, workload tracking |
| `@glassbooth/core/orchestrator` | `src/core/orchestrator.ts` | Sequential/parallel/pipeline/race/conditional workflows, explicit `task.approvedBy`, circuit breakers, mutually verified messaging, trace spans, checkpoints |
| `@glassbooth/core/guard` | `src/core/tool_guard.ts` | Drop-in `createAgentGuard()` wrapper for MCP servers, OpenAI/Anthropic function calls, and Vercel AI SDK tools with async human-in-the-loop approval bridge & budget checks |
| `@glassbooth/core/budget` | `src/core/budget_guard.ts` | Per-agent call-burst caps, hourly/daily USD spend limits, identical-call loop detector, and automatic compartment sealing on breach |
| `@glassbooth/core/mcp-proxy` | `src/core/mcp_proxy.ts` | Zero-code-change transparent JSON-RPC 2.0 MCP stdio proxy (`glassbooth-mcp-proxy` CLI + programmatic API) with policy globs, budget kill-switch, and scrubbed child env |
| `@glassbooth/core/tools` | `src/tools/index.ts` | Identity-, permission-, and schema-gated tool execution + 12 built-in tools with secret-scrubbed subprocesses and injectable `DatabaseAdapter` |
| `@glassbooth/core/plugins` | `src/plugins/plugin_registry.ts` | Dynamic plugin lifecycle, dependency/conflict resolution, before/after/error hooks, auto-disable on repeated errors |
| `@glassbooth/core/extensions` | `src/extensions/extension_manager.ts` | Versioned feature packs with config schema validation, dependency ordering, and automatic rollback on failed upgrades |
| `@glassbooth/core/agents` | `src/agents/index.ts` | Production `RESTAgent` (auth strategies, retry, cache, rate limit, batching) and `CodexAgent` (multi-provider LLM + static code analyzer) |

---

## Transparent MCP Proxy — Zero Code Changes to Third-Party MCP Servers

Put Glassbooth in front of **any existing third-party MCP stdio server** (Postgres MCP, Stripe MCP, GitHub MCP inside Claude Desktop, Cursor, Claude Code, or Codex CLI) without touching the server's code:

```bash
export GLASSBOOTH_SECRET="$(node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))")"
npx --yes --package=github:Caveman410/glassbooth glassbooth-mcp-proxy --policy ./policy.json --lockfile ./tools.lock.json -- npx -y @modelcontextprotocol/server-postgres
```

Want to discover every tool a server exposes and pin clean SHA-256 definitions before enforcing? Run in **Clear Glass mode** (`--mode watch` or `--mode audit` — **OBSERVE ONLY — NOT BLOCKING**). Glassbooth logs `audit_would_block` events without blocking or auto-sealing, escalates untrusted `destructiveHint` / `openWorldHint` annotations to `requireApproval` (`readOnlyHint` never relaxes rules), and emits both a starter policy and SHA-256 tool lockfile on exit:

```bash
npx --yes --package=github:Caveman410/glassbooth glassbooth-mcp-proxy --env-file ./.env --policy ./policy.json --mode watch --emit-policy ./discovered.policy.json --emit-lockfile ./tools.lock.json -- npx -y @modelcontextprotocol/server-postgres
```

Example `policy.json`:

```json
{
  "agent": "backend",
  "defaultAction": "deny",
  "allow": ["read_*", "list_*", "query_*"],
  "requireApproval": ["delete_*", "drop_*", "refund_*"],
  "deny": ["exec_shell"],
  "approvalChain": ["ops", "commander"],
  "toolCostsUsd": { "*": 0.01, "query_*": 0.005 },
  "budget": {
    "maxCallsPerMinute": 30,
    "maxSpendUsdPerHour": 5.0,
    "maxConsecutiveIdenticalCalls": 4,
    "autoSealOnBreach": true
  },
  "passThroughEnv": ["DATABASE_URL"]
}
```

Every `tools/call` and `tools/list` JSON-RPC frame is inspected in-path: invisible Unicode tag/bidi/zero-width smuggling and mutated tool definitions ("rug-pulls") are stripped from `tools/list` and quarantined automatically (`TOOL_POISONING_DETECTED` / `TOOL_DRIFT_DETECTED`), `GLASSBOOTH_*` secrets are always stripped from child env, and runaway loops or spend breaches seal the compartment.

---

## Drop-In MCP & AI SDK Tool Guard (5 Lines)

Wrap any existing MCP server tool, OpenAI/Anthropic function handler, or Vercel AI SDK v5–v7 `{ description, inputSchema, execute }` tool object (also backward-compatible with v3/v4 `parameters`) without rewriting your agent stack:

```ts
import { initializeAgent, setAgentBudget, createAgentGuard, evaluatePolicyDryRun } from '@glassbooth/core';

initializeAgent('backend');
setAgentBudget('backend', {
  maxCallsPerMinute: 30,
  maxSpendUsdPerHour: 10,
  maxConsecutiveIdenticalCalls: 4,
  autoSealOnBreach: true,
});

const guard = createAgentGuard({
  agent: 'backend',
  onApprovalRequired: async ({ operation, approvalChain }) => {
    // Wire to Slack, Discord, CLI prompt, or Glassbooth Pro Control Deck (Glass Knock)
    return { approved: true, approvers: approvalChain };
  },
});

const safeTools = guard.wrapToolMap({
  query_database: async (sql: string) => ({ rows: [], sql }),
  drop_database: async (table: string) => ({ dropped: table }),
});

await safeTools.query_database('SELECT 1'); // allowed immediately
await safeTools.drop_database('sessions');  // pauses -> runs onApprovalRequired -> verified via executeApproved()

// Side-effect-free policy dry-run (never increments violations or auto-seals)
const preview = evaluatePolicyDryRun('backend', 'drop_database');
```

For Vercel AI SDK v5–v7 tool objects, call `guard.wrapAiSdkTools({ query_database: { description: '...', inputSchema: schema, execute: async (input) => ... } })` (or pass `{ syncNeedsApproval: true }` as the 3rd arg / call `guard.needsApproval(op)` for AI SDK v6/v7 `needsApproval` integration) while gating `execute`. For MCP servers, use `guard.wrapMcpHandler('drop_database', handler)` to return structured `{ isError: true, content: [{ type: 'text', text: '[GLASSBOOTH:...] ...' }] }` responses instead of crashing the transport.

---

## OWASP Top 10 for Agentic Applications (2026) — Honest Coverage Matrix

| OWASP ID | Risk | Glassbooth Coverage | Mechanism / Honest Boundary |
|---|---|---|---|
| **ASI01** | Agent Goal Hijack | **Blast-Radius Containment** | Cannot stop prompt injection inside the LLM, but blocks hijacked plans from invoking out-of-manifest or unapproved destructive actions in code. |
| **ASI02** | Tool Misuse & Exploitation | **Enforced in Code** | Capability manifests, three-gate `executeTool()`, schema validation, transparent MCP stdio proxy, and per-agent budget/loop caps. |
| **ASI03** | Identity & Privilege Abuse | **Enforced in Code** | Constant-time HMAC-SHA256 identity (`timingSafeEqual`), TTL key rotation, `structuredClone` isolation, downward-only RBAC, rank-checked grants & overrides. |
| **ASI04** | Agentic Supply Chain Vulnerabilities | **Partial** | Zero third-party runtime deps eliminates transitive npm risk; transparent MCP proxy pins canonical SHA-256 `tools/list` hashes (`--lockfile`), detects invisible-Unicode poisoning, and quarantines mid-session rug-pulls; versioned extension rollback. (Does not perform SBOM attestation.) |
| **ASI05** | Unexpected Code Execution (RCE) | **Partial (See Non-Goals)** | `code_execute` & local CLI avoid shell interpolation (`execFileSync`) and scrub secrets via `buildScrubbedEnv()`, **but require OS/container sandboxing for untrusted code.** |
| **ASI06** | Memory & Context Poisoning | **Out of Scope (App Layer)** | Vector/memory validation lives in your app; Glassbooth still bounds downstream tool execution even if memory is tainted. |
| **ASI07** | Insecure Inter-Agent Communication | **Enforced in Code** | `Orchestrator.sendMessage()` enforces `verifyMutual()` cryptographic verification on both sender and recipient before delivery. |
| **ASI08** | Cascading Failures | **Enforced in Code** | Per-agent circuit breakers, call-burst & spend kill-switches, and cross-layer auto-suspension sealing compromised compartments. |
| **ASI09** | Human-Agent Trust Exploitation | **Enforced in Code** | Multi-step independent approval chains (`executeApproved`), hard self-approval block, no silent orchestrator auto-approval, and HMAC-signed Glass Knock Slack/Discord approvals in Glassbooth Pro. |
| **ASI10** | Rogue Agents | **Enforced in Code** | Automatic compartment suspension on repeated out-of-manifest probes or budget/loop breaches (+ restart-safe SQLite sealing & 1-click kill-switch in Glassbooth Pro). |

---

## Containment Guarantees

1. **No Self-Approval & Full Chain Verification** — `executeApproved()` rejects any requester attempting to approve its own operation, checks `detectConflictOfInterest()` across approvers, verifies every approver's active HMAC identity, requires *every* approver listed in `approvalChain`, and enforces cooldowns and hourly rate limits even on approved executions.
2. **Real Auto-Suspension & Runaway Budget Kill-Switch** — Out-of-manifest probes always log a `PolicyViolation` (even under `delegate` escalation), and `recordAndCheckBudget()` detects identical-call loops, call bursts, and spend caps. Tripping either threshold seals the agent across policy, identity, tools, and MCP proxy traffic until explicitly cleared and resumed.
3. **Authorized Overrides Only** — `grantOverride()` verifies the granter's active identity and requires either `admin` permission or `(granter !== target && hasPermission(granter, 'approve') && granterLevel > targetLevel)`. Unauthorized callers throw and record a violation.
4. **No Silent Orchestrator Auto-Approval** — `Orchestrator` never auto-approves restricted operations using `workflow.initiatedBy`; callers must explicitly pass `task.approvedBy`.
5. **Three-Gate Tool Execution** — `executeTool()` enforces `verifyAgent()`, `hasPermission()` for every `requiredPermissions` entry, and `validateInput()` before invoking any tool.
6. **Secret Scrubbing & Fail-Closed DB Tools** — Subprocess execution (`codeExecuteTool`, `CodexAgent`, and `spawnMcpStdioProxy`) avoids shell interpolation and strips `GLASSBOOTH_*` secrets and common secret/token/password/API-key variables. `databaseQueryTool` and `databaseMutateTool` fail closed until a real `DatabaseAdapter` is injected via `setDatabaseAdapter()`.

---

## Security Scope & Non-Goals

Glassbooth is an **in-process TypeScript defense-in-depth security and containment library** (plus a stdio MCP proxy), not an OS kernel or hardware sandbox:

- **In-process trust boundary:** Because state lives in Node.js memory, callers running arbitrary untrusted code in the same V8 isolate could bypass in-process guards unless isolated in a separate worker, container, or VM.
- **Subprocess execution (`code_execute`):** Scrubs sensitive environment variables, avoids shell interpolation, and enforces timeouts and buffer caps, **but is not an OS/container sandbox** — it does not restrict filesystem or network syscalls. Pair with containers, gVisor, Firecracker, or nsjail when executing untrusted code.
- **Persistence:** Identity registries, policy state, budgets, rate limits, and audit logs are in-memory by default in the MIT core.

---

## Need Persistent Audit Trails, Glass Knock Approvals & a Control Deck UI?

The core `@glassbooth/core` library is 100% free and MIT-licensed forever. If you want the complete self-hosted production control plane on top of Glassbooth Core, **Glassbooth Pro** adds:

- **Self-Hosted Control Deck UI** — live fleet status, 1-click **Seal Compartment** kill-switch, live per-agent **Budget & Loop Cap Editor**, zero-side-effect **Policy Dry-Run Tester**, and **Webhook Health & Self-Test** streamed via SSE
- **1-Command Setup & Cross-Process Multi-MCP Sync** — `npm run init`, `npm run doctor`, secret-safe `--env-file` IDE configs (Claude Desktop, Cursor, Claude Code, Codex), and shared SQLite WAL sync across multiple wrapped MCP servers
- **Glass Knock Signed Approvals (Slack, Discord & Webhooks)** — pause high-risk tool calls & **transparent MCP proxy calls** mid-flight with Nutrition Label payloads (`payloadSha256`, tool name, summary), retry transient webhook failures, and resume via unfurler-safe HMAC-signed one-time links
- **Restart-Safe SQLite WAL Persistence & Production Ops Kit** — re-seals suspended agents and restores budget caps on boot, streams RFC-4180 CSV/NDJSON/JSON exports, and ships Caddy, Nginx, Cloudflare Tunnel, systemd, and Docker Compose configs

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
