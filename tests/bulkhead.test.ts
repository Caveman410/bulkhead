import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { PassThrough } from 'node:stream';
import {
  // Identity
  DEFAULT_AGENT_IDS,
  initializeAgent,
  verifyAgent,
  verifyMutual,
  rotateIdentity,
  suspendAgent,
  resumeAgent,
  terminateAgent,
  heartbeat,
  getAgent,
  getAuditLog,
  configure,
  // Roles & RBAC
  registerRole,
  hasPermission,
  canDelegate,
  grantTemporaryPermission,
  findBestAgentForSkill,
  detectConflictOfInterest,
  getReportingChain,
  getRole,
  // Manifest & Policy
  registerManifest,
  enforcePolicy,
  executeApproved,
  grantOverride,
  clearPolicySuspension,
  isPolicySuspended,
  getViolations,
  onPolicyEvent,
  // Orchestrator, Drop-in Guard, Budget Guard & Transparent MCP Proxy
  Orchestrator,
  createAgentGuard,
  BulkheadBlockedError,
  setAgentBudget,
  getAgentBudgetStatus,
  recordAndCheckBudget,
  onBudgetEvent,
  createMcpProxyEngine,
  spawnMcpStdioProxy,
  buildProxyChildEnv,
  // Tools
  registerTool,
  executeTool,
  setDatabaseAdapter,
  ALL_BUILTIN_TOOLS,
  // Plugins & Extensions
  registerPlugin,
  loadPlugin,
  unloadPlugin,
  registerExtension,
  installExtension,
  upgradeExtension,
  getExtensionStatus,
  createMonitoringExtension,
  // Agents
  RESTAgent,
  CodexAgent,
  // Reset helper
  resetAllState,
  type PolicyEvent,
  type ExtensionDefinition,
  type GuardAuditEvent,
  type BudgetEvent,
} from '../src/index.js';

const TEST_SECRET = 'bulkhead-test-secret-key-at-least-32-bytes-long-0123456789';

function initDefaultSquad(): void {
  for (const id of DEFAULT_AGENT_IDS) {
    initializeAgent(id);
  }
}

beforeEach(() => {
  process.env.BULKHEAD_SECRET = TEST_SECRET;
  resetAllState();
  configure({
    ttlMs: 3_600_000,
    heartbeatIntervalMs: 30_000,
    maxAuditEntries: 1000,
    rotateOnExpiry: true,
  });
});

afterEach(() => {
  delete process.env.TEST_API_KEY;
  delete process.env.AWS_SECRET_ACCESS_KEY;
});

// ─── 1. Cryptographic Identity & Lifecycle ────────────────────────────────────

describe('BULKHEAD Identity Layer', () => {
  it('rejects missing or short BULKHEAD_SECRET', () => {
    delete process.env.BULKHEAD_SECRET;
    expect(() => initializeAgent('commander')).toThrow(/min 32 characters/);

    process.env.BULKHEAD_SECRET = 'too-short';
    expect(() => initializeAgent('commander')).toThrow(/min 32 characters/);
  });

  it('rejects invalid agent IDs', () => {
    expect(() => initializeAgent('')).toThrow(/Invalid agent ID/);
    expect(() => initializeAgent('bad agent!')).toThrow(/Invalid agent ID/);
    expect(() => initializeAgent('../escape')).toThrow(/Invalid agent ID/);
  });

  it('issues verifiable HMAC-SHA256 identity and enforces deep defensive-copy isolation', () => {
    const identity = initializeAgent('backend', { region: 'us-west', nested: { tier: 1 } });
    expect(identity.signature).toMatch(/^[a-f0-9]{64}$/);
    expect(verifyAgent('backend')).toEqual({ valid: true });

    // Mutate returned copy (including nested metadata) — internal registry state must stay intact
    identity.signature = '0'.repeat(64);
    (identity.metadata.nested as { tier: number }).tier = 999;

    expect(verifyAgent('backend')).toEqual({ valid: true });
    expect((getAgent('backend')?.metadata.nested as { tier: number }).tier).toBe(1);
  });

  it('rejects identity verification when BULKHEAD_SECRET changes', () => {
    initializeAgent('engineer');
    expect(verifyAgent('engineer').valid).toBe(true);

    process.env.BULKHEAD_SECRET = 'completely-different-secret-key-at-least-32-chars!!';
    const check = verifyAgent('engineer');
    expect(check.valid).toBe(false);
    expect(check.reason).toContain('Signature verification failed');
  });

  it('rotates active identity cleanly and blocks rotation of suspended or terminated agents', () => {
    const original = initializeAgent('ops', { env: 'prod' });
    const rotated = rotateIdentity('ops');
    expect(rotated.id).not.toBe(original.id);
    expect(rotated.signature).not.toBe(original.signature);
    expect(rotated.version).toBe(2);
    expect(rotated.metadata).toEqual({ env: 'prod', previousId: original.id });
    expect(verifyAgent('ops').valid).toBe(true);

    suspendAgent('ops', 'manual hold');
    expect(() => rotateIdentity('ops')).toThrow(/suspended/);
    expect(verifyAgent('ops')).toEqual({ valid: false, reason: 'Agent is suspended' });

    resumeAgent('ops');
    expect(verifyAgent('ops').valid).toBe(true);

    terminateAgent('ops');
    expect(() => rotateIdentity('ops')).toThrow(/terminated/);
    expect(verifyAgent('ops')).toEqual({ valid: false, reason: 'Agent is terminated' });
  });

  it('enforces TTL expiry and auto-rotation behavior', async () => {
    configure({ ttlMs: 10, rotateOnExpiry: false });
    initializeAgent('design');
    await new Promise(r => setTimeout(r, 25));
    const expired = verifyAgent('design');
    expect(expired.valid).toBe(false);
    expect(expired.reason).toContain('expired');

    configure({ ttlMs: 60_000, rotateOnExpiry: true });
    const autoRotated = verifyAgent('design');
    expect(autoRotated.valid).toBe(true);
    expect(autoRotated.reason).toContain('auto-rotated');
    expect(getAgent('design')?.version).toBe(2);
  });

  it('enforces mutual verification and records audit trail', () => {
    initializeAgent('commander');
    initializeAgent('backend');

    expect(verifyMutual('commander', 'backend').trusted).toBe(true);

    suspendAgent('backend', 'breach');
    const mutual = verifyMutual('commander', 'backend');
    expect(mutual.trusted).toBe(false);
    expect(mutual.reason).toContain('Target agent');

    heartbeat('commander');
    const logs = getAuditLog({ agentName: 'backend' });
    expect(logs.some(e => e.action === 'initialize')).toBe(true);
    expect(logs.some(e => e.action === 'suspend')).toBe(true);
  });
});

// ─── 2. Custom Agents & RBAC Hierarchy ────────────────────────────────────────

describe('BULKHEAD Roles, Delegation & Custom Agents', () => {
  it('supports registering custom agent IDs end-to-end across identity, roles, and manifest', () => {
    registerRole({
      agent: 'billing-bot',
      title: 'Billing Worker',
      level: 50,
      permissions: ['read', 'execute'],
      skills: [{ domain: 'api', proficiency: 'expert', description: 'Billing APIs' }],
      canApproveFor: [],
      reportsTo: 'ops',
      maxConcurrentTasks: 3,
    });

    registerManifest({
      agent: 'billing-bot',
      escalationTarget: 'ops',
      escalationStrategy: 'delegate',
      maxViolationsBeforeSuspend: 3,
      operations: [
        { name: 'fetch_invoice', category: 'core', description: 'Read invoices', requiresApproval: false },
        {
          name: 'issue_refund',
          category: 'dangerous',
          description: 'Issue refund',
          requiresApproval: true,
          approvalChain: ['ops', 'commander'],
        },
      ],
    });

    initializeAgent('commander');
    initializeAgent('ops');
    initializeAgent('billing-bot', { team: 'billing' });

    expect(getRole('billing-bot')?.level).toBe(50);
    expect(hasPermission('billing-bot', 'execute')).toBe(true);
    expect(hasPermission('billing-bot', 'delete')).toBe(false);
    expect(getReportingChain('billing-bot')).toEqual(['billing-bot', 'ops', 'commander']);

    expect(enforcePolicy('billing-bot', 'fetch_invoice').allowed).toBe(true);
    expect(enforcePolicy('billing-bot', 'issue_refund').requiresApproval).toBe(true);
    expect(executeApproved('billing-bot', 'issue_refund', ['ops', 'commander']).allowed).toBe(true);
  });

  it('enforces downward-only delegation and flags self-delegation as conflict of interest', () => {
    const self = canDelegate('commander', 'commander');
    expect(self.allowed).toBe(false);
    expect(self.conflictOfInterest).toBe(true);

    expect(canDelegate('commander', 'backend').allowed).toBe(true);
    expect(canDelegate('backend', 'commander').allowed).toBe(false);
    expect(canDelegate('qa', 'design').allowed).toBe(false); // same level 60
  });

  it('enforces rank, approve-authority, permission ownership, and TTL expiry on temporary grants', async () => {
    expect(() => grantTemporaryPermission('qa', 'admin', 'design', 10_000, 'nope')).toThrow(/insufficient level/);
    expect(() => grantTemporaryPermission('design', 'execute', 'backend', 10_000, 'no approve perm')).toThrow(/lacks approve or admin permission/);
    expect(() => grantTemporaryPermission('design', 'deploy', 'engineer', 10_000, 'unheld perm')).toThrow(/does not have "deploy" permission/);
    expect(() => grantTemporaryPermission('design', 'deploy', 'design', 10_000, 'self')).toThrow(/insufficient level/);
    expect(() => grantTemporaryPermission('design', 'deploy', 'commander', 0, 'bad ttl')).toThrow(/positive/);

    const grant = grantTemporaryPermission('design', 'execute', 'commander', 25, 'temporary UI build');
    expect(grant.permission).toBe('execute');
    expect(hasPermission('design', 'execute')).toBe(true);

    await new Promise(r => setTimeout(r, 40));
    expect(hasPermission('design', 'execute')).toBe(false);
  });

  it('routes skills to highest-proficiency available agent and detects approval chain conflicts', () => {
    const dbLead = findBestAgentForSkill('database');
    expect(dbLead?.agent).toBe('backend');

    const dupConflict = detectConflictOfInterest(['ops', 'ops']);
    expect(dupConflict.hasConflict).toBe(true);

    const validChain = detectConflictOfInterest(['ops', 'commander']);
    expect(validChain.hasConflict).toBe(false);
  });
});

// ─── 3. Adversarial Policy Engine & Containment Tests ─────────────────────────

describe('BULKHEAD Adversarial Policy & Containment Security', () => {
  beforeEach(() => {
    initDefaultSquad();
  });

  it('P0-1: hard-blocks self-approval and records a policy violation', () => {
    const result = executeApproved('backend', 'drop_database', 'backend');
    expect(result.allowed).toBe(false);
    expect(result.reason).toContain('Self-approval');
    expect(getViolations('backend').length).toBeGreaterThanOrEqual(1);
  });

  it('P0-1: rejects partial multi-step approval chains and succeeds only with full independent chain', () => {
    // drop_database requires ['ops', 'commander']
    const partial = executeApproved('backend', 'drop_database', ['commander']);
    expect(partial.allowed).toBe(false);
    expect(partial.reason).toContain('ops');

    // Duplicate approver rejected
    const duplicate = executeApproved('backend', 'drop_database', ['ops', 'ops']);
    expect(duplicate.allowed).toBe(false);

    // Suspended approver rejected
    suspendAgent('ops', 'compromised');
    const suspendedApprover = executeApproved('backend', 'drop_database', ['ops', 'commander']);
    expect(suspendedApprover.allowed).toBe(false);
    expect(suspendedApprover.reason).toContain('Approver "ops"');

    // Resume ops -> full independent chain succeeds
    resumeAgent('ops');
    const full = executeApproved('backend', 'drop_database', ['ops', 'commander']);
    expect(full.allowed).toBe(true);
  });

  it('P0-1: enforces cooldowns and hourly rate limits even on executeApproved()', () => {
    // First approved drop_database succeeds (cooldownMs = 600_000)
    expect(executeApproved('backend', 'drop_database', ['ops', 'commander']).allowed).toBe(true);

    // Immediate second approved call must be blocked by cooldown
    const second = executeApproved('backend', 'drop_database', ['ops', 'commander']);
    expect(second.allowed).toBe(false);
    expect(second.reason.toLowerCase()).toContain('cooldown');

    // qa stress_test has maxExecutionsPerHour = 3, approvalChain = ['ops']
    expect(executeApproved('qa', 'stress_test', 'ops').allowed).toBe(true);
    expect(executeApproved('qa', 'stress_test', 'ops').allowed).toBe(true);
    expect(executeApproved('qa', 'stress_test', 'ops').allowed).toBe(true);

    const fourth = executeApproved('qa', 'stress_test', 'ops');
    expect(fourth.allowed).toBe(false);
    expect(fourth.reason).toContain('Rate limit');
  });

  it('P0-2: real auto-suspension seals the compartment on repeated out-of-manifest violations', () => {
    const events: PolicyEvent[] = [];
    const unsub = onPolicyEvent(e => events.push(e));

    // backend has escalationStrategy: 'delegate', maxViolationsBeforeSuspend: 5
    for (let i = 0; i < 5; i++) {
      const decision = enforcePolicy('backend', `unauthorized_op_${i}`);
      expect(decision.allowed).toBe(false);
    }

    unsub();

    // Must emit agent_suspended AND suspend in both policy and identity layers
    expect(events.some(e => e.type === 'agent_suspended' && e.agent === 'backend')).toBe(true);
    expect(isPolicySuspended('backend')).toBe(true);
    expect(verifyAgent('backend')).toEqual({ valid: false, reason: 'Agent is suspended' });

    // Even a previously allowed CORE operation is now blocked!
    const coreAfterBreach = enforcePolicy('backend', 'query_database');
    expect(coreAfterBreach.allowed).toBe(false);
    expect(coreAfterBreach.reason.toLowerCase()).toContain('suspended');

    // Even executeApproved is blocked while suspended!
    const approvedAfterBreach = executeApproved('backend', 'drop_database', ['ops', 'commander']);
    expect(approvedAfterBreach.allowed).toBe(false);

    // Operator explicitly clears containment + resumes identity -> core ops restored
    clearPolicySuspension('backend');
    resumeAgent('backend');
    expect(enforcePolicy('backend', 'query_database').allowed).toBe(true);
  });

  it('P0-3: blocks unauthorized callers from granting policy overrides', async () => {
    // Self-override by non-admin qa must throw and log violation
    expect(() =>
      grantOverride('qa', 'drop_database', 'qa', 'self escalation', 60_000)
    ).toThrow(/not authorized to grant policy overrides/);
    expect(getViolations('qa').length).toBeGreaterThanOrEqual(1);

    // Non-approver cannot grant override
    expect(() =>
      grantOverride('qa', 'drop_database', 'backend', 'peer boost', 60_000)
    ).toThrow(/not authorized to grant policy overrides/);

    // Suspended granter blocked
    suspendAgent('commander', 'audit lock');
    expect(() =>
      grantOverride('backend', 'drop_database', 'commander', 'locked', 60_000)
    ).toThrow(/failed identity verification/);
    resumeAgent('commander');

    // Authorized commander grant succeeds for both approval-gated and out-of-manifest ops, and expires cleanly
    const ov = grantOverride('backend', 'drop_database', 'commander', 'incident remediation', 60_000);
    expect(ov.grantedBy).toBe('commander');
    expect(enforcePolicy('backend', 'drop_database').allowed).toBe(true);

    const shortOv = grantOverride('qa', 'custom_emergency_scan', 'commander', 25, 'short override');
    expect(shortOv.grantedBy).toBe('commander');
    expect(enforcePolicy('qa', 'custom_emergency_scan').allowed).toBe(true);
    await new Promise(r => setTimeout(r, 40));
    expect(enforcePolicy('qa', 'custom_emergency_scan').allowed).toBe(false);
  });
});

// ─── 4. Adversarial Tool Registry & Built-in Tools Security ───────────────────

describe('BULKHEAD Tool Registry & Built-in Tools', () => {
  beforeEach(() => {
    initDefaultSquad();
    for (const tool of ALL_BUILTIN_TOOLS) {
      registerTool(tool);
    }
  });

  it('P0-4: blocks unverified, suspended, under-permissioned, and invalid-input tool calls', async () => {
    // Unregistered / unverified agent blocked
    const unknownAgent = await executeTool(
      'json_transform',
      { data: { a: 1 }, jmesPath: 'a' },
      { agent: 'ghost-agent', operation: 'read', requestId: 'r-1' }
    );
    expect(unknownAgent.success).toBe(false);
    expect(unknownAgent.error).toContain('Identity verification failed');

    // Missing RBAC permission blocked: design only has ['read', 'write'], not 'execute'
    const noPerm = await executeTool(
      'code_execute',
      { code: 'console.log("hi")', language: 'javascript' },
      { agent: 'design', operation: 'design_component', requestId: 'r-2' }
    );
    expect(noPerm.success).toBe(false);
    expect(noPerm.error).toContain('Permission denied');
    expect(noPerm.error).toContain('execute');

    // Invalid schema input blocked before tool execution
    const badInput = await executeTool(
      'code_execute',
      { code: 'console.log(1)', language: 'ruby' },
      { agent: 'engineer', operation: 'generate_code', requestId: 'r-3' }
    );
    expect(badInput.success).toBe(false);
    expect(badInput.error).toContain('Input validation failed');

    // Suspended agent blocked immediately
    suspendAgent('engineer', 'policy hold');
    const suspendedCall = await executeTool(
      'json_transform',
      { data: { ok: true }, jmesPath: 'ok' },
      { agent: 'engineer', operation: 'generate_code', requestId: 'r-4' }
    );
    expect(suspendedCall.success).toBe(false);
    expect(suspendedCall.error).toContain('suspended');
  });

  it('P0-5: code_execute runs JS cleanly AND scrubs BULKHEAD_SECRET & API keys from child env', async () => {
    process.env.TEST_API_KEY = 'super-secret-api-key-value';
    process.env.AWS_SECRET_ACCESS_KEY = 'aws-top-secret';

    const result = await executeTool<{ stdout: string; stderr: string; exitCode: number }>(
      'code_execute',
      {
        code: 'console.log(JSON.stringify({ bulkhead: process.env.BULKHEAD_SECRET ?? null, api: process.env.TEST_API_KEY ?? null, aws: process.env.AWS_SECRET_ACCESS_KEY ?? null }))',
        language: 'javascript',
      },
      { agent: 'engineer', operation: 'generate_code', requestId: 'r-scrub' }
    );

    expect(result.success).toBe(true);
    expect(result.data?.exitCode).toBe(0);
    const parsed = JSON.parse(result.data!.stdout.trim()) as Record<string, unknown>;
    expect(parsed).toEqual({ bulkhead: null, api: null, aws: null });
  });

  it('P0-5: database tools fail closed when unconfigured and delegate to injected DatabaseAdapter', async () => {
    const unconfigured = await executeTool(
      'database_query',
      { query: 'SELECT 1' },
      { agent: 'backend', operation: 'query_database', requestId: 'r-db-1' }
    );
    expect(unconfigured.success).toBe(false);
    expect(unconfigured.error).toContain('No database adapter configured');

    setDatabaseAdapter({
      query: async (query, params) => ({
        rows: [{ query, params, ok: true }],
        rowCount: 1,
        durationMs: 2,
      }),
      mutate: async () => ({ affectedRows: 3, durationMs: 4 }),
    });

    const configuredQuery = await executeTool<{ rows: unknown[]; rowCount: number }>(
      'database_query',
      { query: 'SELECT * FROM users WHERE id = $1', params: [42] },
      { agent: 'backend', operation: 'query_database', requestId: 'r-db-2' }
    );
    expect(configuredQuery.success).toBe(true);
    expect(configuredQuery.data?.rowCount).toBe(1);

    const configuredMutate = await executeTool<{ affectedRows: number }>(
      'database_mutate',
      { query: 'UPDATE users SET active = true' },
      { agent: 'backend', operation: 'write_database', requestId: 'r-db-3' }
    );
    expect(configuredMutate.success).toBe(true);
    expect(configuredMutate.data?.affectedRows).toBe(3);
  });

  it('blocks prototype pollution keys in json_transform and validates schemas via schema_validate', async () => {
    const protoAttempt = await executeTool(
      'json_transform',
      { data: { user: { name: 'Chris' } }, jmesPath: '__proto__.polluted' },
      { agent: 'backend', operation: 'query_database', requestId: 'r-proto' }
    );
    expect(protoAttempt.success).toBe(false);
    expect(protoAttempt.error).toContain('Disallowed property path segment');

    const validPath = await executeTool(
      'json_transform',
      { data: { user: { name: 'Chris' } }, jmesPath: 'user.name' },
      { agent: 'backend', operation: 'query_database', requestId: 'r-ok' }
    );
    expect(validPath.success).toBe(true);
    expect(validPath.data).toBe('Chris');

    const schemaCheck = await executeTool<{ valid: boolean; errors: string[] }>(
      'schema_validate',
      {
        data: { name: 'bulkhead' },
        schema: { required: ['name', 'version'], properties: { name: { type: 'string' } } },
      },
      { agent: 'qa', operation: 'run_tests', requestId: 'r-schema' }
    );
    expect(schemaCheck.success).toBe(true);
    expect(schemaCheck.data?.valid).toBe(false);
    expect(schemaCheck.data?.errors[0]).toContain('version');
  });
});

// ─── 5. Orchestrator, Plugins, Extensions & Built-in Agents ───────────────────

describe('BULKHEAD Orchestrator, Plugins, Extensions & Built-in Agents', () => {
  beforeEach(() => {
    initDefaultSquad();
  });

  it('orchestrator rejects restricted tasks without explicit approvedBy (no silent auto-approval)', async () => {
    const orch = new Orchestrator();
    orch.registerExecutor('drop_database', async () => 'dropped');

    // Initiated by commander, assigned to backend, WITHOUT explicit task.approvedBy -> MUST FAIL
    const unapprovedWf = orch.createWorkflow({
      name: 'Unapproved Drop',
      mode: 'sequential',
      initiatedBy: 'commander',
      tasks: [
        {
          name: 'Drop tables',
          description: 'Attempt drop without explicit approval',
          assignedTo: 'backend',
          operation: 'drop_database',
          input: {},
          priority: 90,
          maxRetries: 0,
          metadata: {},
        },
      ],
    });

    const unapprovedResults = await orch.executeWorkflow(unapprovedWf.id);
    expect(unapprovedResults[0].status).toBe('failed');
    expect(unapprovedResults[0].error).toContain('explicit task.approvedBy required');

    // With full explicit approvalChain ['ops', 'commander'] -> MUST SUCCEED
    const approvedWf = orch.createWorkflow({
      name: 'Approved Drop',
      mode: 'sequential',
      initiatedBy: 'commander',
      tasks: [
        {
          name: 'Drop tables',
          description: 'Approved cleanup',
          assignedTo: 'backend',
          operation: 'drop_database',
          approvedBy: ['ops', 'commander'],
          input: {},
          priority: 90,
          maxRetries: 0,
          metadata: {},
        },
      ],
    });

    const approvedResults = await orch.executeWorkflow(approvedWf.id);
    expect(approvedResults[0].status).toBe('completed');
    expect(approvedResults[0].output).toBe('dropped');
  });

  it('orchestrator runs pipeline mode, trips circuit breaker on repeated failures, and delivers mutually verified messages', async () => {
    const orch = new Orchestrator({ circuitBreakerThreshold: 2, circuitBreakerResetMs: 60_000 });
    orch.registerExecutor('generate_code', async (input) => `${String(input)} -> compiled`);
    orch.registerExecutor('run_tests', async (input) => `${String(input)} -> tested`);

    const pipeline = orch.createWorkflow({
      name: 'Build Pipeline',
      mode: 'pipeline',
      initiatedBy: 'commander',
      tasks: [
        {
          name: 'Generate',
          description: 'Write feature',
          assignedTo: 'engineer',
          operation: 'generate_code',
          input: 'spec',
          priority: 50,
          maxRetries: 0,
          metadata: {},
        },
        {
          name: 'Test',
          description: 'Verify feature',
          assignedTo: 'qa',
          operation: 'run_tests',
          input: null,
          priority: 50,
          maxRetries: 0,
          metadata: {},
        },
      ],
    });

    const pipeResults = await orch.executeWorkflow(pipeline.id);
    expect(pipeResults.every(r => r.status === 'completed')).toBe(true);
    expect(pipeResults[1].output).toBe('spec -> compiled -> tested');

    // Circuit breaker trip after 2 failures
    orch.registerExecutor('query_database', async () => {
      throw new Error('DB timeout');
    });

    for (let i = 0; i < 2; i++) {
      const failWf = orch.createWorkflow({
        name: `Fail ${i}`,
        mode: 'sequential',
        initiatedBy: 'commander',
        tasks: [{
          name: 'Query',
          description: 'Failing query',
          assignedTo: 'backend',
          operation: 'query_database',
          input: {},
          priority: 50,
          maxRetries: 0,
          metadata: {},
        }],
      });
      const res = await orch.executeWorkflow(failWf.id);
      expect(res[0].status).toBe('failed');
    }

    // 3rd call must be short-circuited by open circuit breaker
    const openWf = orch.createWorkflow({
      name: 'Circuit Open Check',
      mode: 'sequential',
      initiatedBy: 'commander',
      tasks: [{
        name: 'Query',
        description: 'Blocked by circuit breaker',
        assignedTo: 'backend',
        operation: 'query_database',
        input: {},
        priority: 50,
        maxRetries: 0,
        metadata: {},
      }],
    });
    const openRes = await orch.executeWorkflow(openWf.id);
    expect(openRes[0].status).toBe('failed');
    expect(openRes[0].error).toContain('Circuit breaker open');

    // Mutually verified messaging
    const received: unknown[] = [];
    orch.onMessage('qa', 'alerts', msg => received.push(msg.payload));
    const msg = orch.sendMessage('commander', 'qa', 'alerts', { incident: 'cb-open' });
    expect(received).toEqual([{ incident: 'cb-open' }]);
    orch.acknowledgeMessage(msg.id);
    expect(orch.getMessages('qa', 'alerts', true)).toHaveLength(0);
  });

  it('plugin before-hooks can block orchestrator tasks and extension upgrades roll back on error', async () => {
    registerPlugin({
      manifest: {
        name: 'freeze-window',
        version: '1.0.0',
        description: 'Blocks code generation during freeze',
        author: 'BULKHEAD',
        license: 'MIT',
        compatibility: { bulkheadVersion: '>=1.0.0' },
        permissions: ['audit'],
        tags: ['guardrail'],
      },
      hooks: {
        onBeforeExecute: async (_agent, op) =>
          op === 'generate_code'
            ? { proceed: false, reason: 'Deploy freeze active' }
            : { proceed: true },
      },
    });
    expect((await loadPlugin('freeze-window')).success).toBe(true);

    const orch = new Orchestrator();
    orch.registerExecutor('generate_code', async () => 'code');
    const wf = orch.createWorkflow({
      name: 'Freeze Check',
      mode: 'sequential',
      initiatedBy: 'commander',
      tasks: [{
        name: 'Gen',
        description: 'Blocked by plugin',
        assignedTo: 'engineer',
        operation: 'generate_code',
        input: {},
        priority: 50,
        maxRetries: 0,
        metadata: {},
      }],
    });

    const res = await orch.executeWorkflow(wf.id);
    expect(res[0].status).toBe('failed');
    expect(res[0].error).toContain('Blocked by plugin "freeze-window"');

    expect((await unloadPlugin('freeze-window')).success).toBe(true);

    // Extension install + failed upgrade automatic rollback
    const monitor = createMonitoringExtension();
    registerExtension(monitor);
    expect((await installExtension('bulkhead-monitoring')).success).toBe(true);
    expect(getExtensionStatus('bulkhead-monitoring')?.version).toBe('1.0.0');

    const brokenUpgrade: ExtensionDefinition = {
      ...monitor,
      manifest: { ...monitor.manifest, version: '2.0.0' },
      onInstall: async () => {
        throw new Error('Incompatible migration');
      },
    };

    const upgrade = await upgradeExtension('bulkhead-monitoring', brokenUpgrade);
    expect(upgrade.success).toBe(false);
    expect(upgrade.rollbackAvailable).toBe(true);
    expect(getExtensionStatus('bulkhead-monitoring')?.version).toBe('1.0.0');
    expect(getExtensionStatus('bulkhead-monitoring')?.state).toBe('active');
  });

  it('RESTAgent and CodexAgent default to functional BULKHEAD IDs and run static analysis cleanly', () => {
    const rest = new RESTAgent({ baseUrl: 'https://api.example.com' });
    expect(rest.name).toBe('backend');

    const customRest = new RESTAgent({ baseUrl: 'https://api.example.com', agentName: 'billing-bot' });
    expect(customRest.name).toBe('billing-bot');

    const codex = new CodexAgent({ provider: { type: 'ollama', model: 'codellama' } });
    expect(codex.name).toBe('engineer');

    const analysis = codex.analyze({
      language: 'typescript',
      checks: ['security', 'types'],
      code: 'const apiKey = "sk-liveSecretToken123456789";\nfunction run(x: any) { return eval(x); }',
    });

    expect(analysis.checks.security.some(f => f.rule === 'no-hardcoded-secrets' || f.rule === 'no-api-tokens')).toBe(true);
    expect(analysis.checks.security.some(f => f.rule === 'no-eval')).toBe(true);
    expect(analysis.checks.types.some(f => f.rule === 'no-explicit-any')).toBe(true);
    expect(analysis.overallScore).toBeLessThan(70);
  });
});

// ─── 6. Drop-In Tool Guard (MCP & AI SDK Adapter) ─────────────────────────────

describe('BULKHEAD Drop-In Tool Guard (MCP & AI SDK)', () => {
  beforeEach(() => {
    initDefaultSquad();
  });

  it('wraps tool maps with policy gating, async human-in-the-loop approval, and audit logging', async () => {
    const audits: GuardAuditEvent[] = [];
    const approvalCalls: string[] = [];

    const guard = createAgentGuard({
      agent: 'backend',
      onApprovalRequired: async ({ operation, approvalChain }) => {
        approvalCalls.push(`${operation}:${approvalChain.join('+')}`);
        return { approved: true, approvers: ['ops', 'commander'] };
      },
      onAudit: (ev) => {
        audits.push(ev);
      },
    });

    const tools = guard.wrapToolMap(
      {
        query_database: async (sql: string) => ({ rows: [sql] }),
        drop_database: async (table: string) => ({ dropped: table }),
      },
      {
        query_database: { requiredPermissions: ['read'] },
        drop_database: { requiredPermissions: ['execute'] },
      }
    );

    // Core op executes immediately
    const queryRes = await tools.query_database('SELECT 1');
    expect(queryRes).toEqual({ rows: ['SELECT 1'] });

    // Restricted op pauses for async approval bridge and verifies full chain via executeApproved()
    const dropRes = await tools.drop_database('temp_sessions');
    expect(dropRes).toEqual({ dropped: 'temp_sessions' });
    expect(approvalCalls).toEqual(['drop_database:ops+commander']);
    expect(audits.filter(a => a.outcome === 'allowed')).toHaveLength(2);
  });

  it('rejects self-approval returned by approval bridge and blocks suspended agents immediately', async () => {
    const badGuard = createAgentGuard({
      agent: 'backend',
      onApprovalRequired: async () => ({
        approved: true,
        approvers: ['backend'], // adversarial self-approval attempt
      }),
    });

    const guardedDrop = badGuard.wrap('drop_database', async () => 'should-not-run');
    await expect(guardedDrop()).rejects.toMatchObject({
      name: 'BulkheadBlockedError',
      code: 'APPROVAL_REJECTED',
    });

    suspendAgent('backend', 'manual seal');
    const guardedRead = badGuard.wrap('query_database', async () => 'ok');
    await expect(guardedRead()).rejects.toBeInstanceOf(BulkheadBlockedError);
    await expect(guardedRead()).rejects.toMatchObject({ code: 'IDENTITY_INVALID' });
  });

  it('wraps MCP handlers with structured isError responses instead of throwing by default', async () => {
    const guard = createAgentGuard({ agent: 'backend' }); // no approval bridge configured

    const mcpDrop = guard.wrapMcpHandler('drop_database', async (input: { table: string }) => ({
      content: [{ type: 'text', text: `Dropped ${input.table}` }],
    }));

    const blocked = await mcpDrop({ table: 'users' });
    expect(blocked.isError).toBe(true);
    expect(blocked.content[0].text).toContain('[BULKHEAD:APPROVAL_REQUIRED]');

    const mcpRead = guard.wrapMcpHandler('query_database', async (input: { sql: string }) => ({
      content: [{ type: 'text', text: `OK:${input.sql}` }],
    }));
    const ok = await mcpRead({ sql: 'SELECT 42' });
    expect(ok.isError).toBeUndefined();
    expect(ok.content[0].text).toBe('OK:SELECT 42');
  });
});

// ─── 7. Runaway Loop & Spend Budget Kill-Switch ───────────────────────────────

describe('BULKHEAD Runaway Loop & Spend Budget Kill-Switch', () => {
  beforeEach(() => {
    initDefaultSquad();
  });

  it('detects runaway identical-call loops and auto-seals the agent compartment', () => {
    const events: BudgetEvent[] = [];
    const unsub = onBudgetEvent(e => events.push(e));

    setAgentBudget('qa', { maxConsecutiveIdenticalCalls: 3, autoSealOnBreach: true });

    expect(recordAndCheckBudget('qa', 'run_tests', 0, '{"suite":"auth"}').allowed).toBe(true);
    expect(recordAndCheckBudget('qa', 'run_tests', 0, '{"suite":"auth"}').allowed).toBe(true);
    expect(recordAndCheckBudget('qa', 'run_tests', 0, '{"suite":"auth"}').allowed).toBe(true);

    // 4th consecutive identical call triggers LOOP_DETECTED + seals qa
    const tripped = recordAndCheckBudget('qa', 'run_tests', 0, '{"suite":"auth"}');
    unsub();

    expect(tripped.allowed).toBe(false);
    expect(tripped.breachType).toBe('LOOP_DETECTED');
    expect(tripped.sealed).toBe(true);
    expect(verifyAgent('qa')).toEqual({ valid: false, reason: 'Agent is suspended' });
    expect(events.some(e => e.breachType === 'LOOP_DETECTED' && e.sealed)).toBe(true);
  });

  it('enforces hourly spend cap and per-minute burst cap through createAgentGuard()', async () => {
    setAgentBudget('backend', { maxSpendUsdPerHour: 0.5, autoSealOnBreach: true });
    const guard = createAgentGuard({ agent: 'backend' });
    const expensiveRead = guard.wrap(
      'query_database',
      async (id: number) => ({ id }),
      { estimatedCostUsd: 0.3 }
    );

    // First call ($0.30 <= $0.50) succeeds
    await expect(expensiveRead(1)).resolves.toEqual({ id: 1 });
    expect(getAgentBudgetStatus('backend').usage.spendLastHourUsd).toBe(0.3);

    // Second call ($0.60 > $0.50) trips BUDGET_EXCEEDED and seals backend
    await expect(expensiveRead(2)).rejects.toMatchObject({
      name: 'BulkheadBlockedError',
      code: 'BUDGET_EXCEEDED',
    });
    expect(verifyAgent('backend')).toEqual({ valid: false, reason: 'Agent is suspended' });
  });
});

// ─── 8. Transparent MCP Stdio Proxy ───────────────────────────────────────────

describe('BULKHEAD Transparent MCP Stdio Proxy', () => {
  beforeEach(() => {
    initDefaultSquad();
  });

  it('intercepts JSON-RPC tools/call messages with glob rules, approval chains, and loop kill-switch', async () => {
    const engine = createMcpProxyEngine({
      policy: {
        agent: 'backend',
        defaultAction: 'deny',
        allow: ['read_*', 'list_*'],
        requireApproval: ['drop_*'],
        deny: ['exec_shell'],
        approvalChain: ['ops', 'commander'],
        budget: { maxConsecutiveIdenticalCalls: 2, autoSealOnBreach: true },
      },
      onApprovalRequired: async ({ operation }) =>
        operation === 'drop_staging'
          ? { approved: true, approvers: ['ops', 'commander'] }
          : { approved: false, reason: 'Rejected by operator' },
    });

    // Non-tool calls (tools/list) forward transparently
    const listRes = await engine.handleClientLine(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }));
    expect(listRes.action).toBe('forward');

    // Allowed glob tool forwards cleanly
    const readRes = await engine.handleClientLine(
      JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'read_users', arguments: { id: 1 } } })
    );
    expect(readRes.action).toBe('forward');

    // Denied tool returns MCP isError JSON-RPC payload without forwarding
    const denyRes = await engine.handleClientLine(
      JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'exec_shell', arguments: { cmd: 'rm -rf /' } } })
    );
    expect(denyRes.action).toBe('respond');
    if (denyRes.action === 'respond') {
      const parsed = JSON.parse(denyRes.responseLine) as { id: number; result: { isError: boolean; content: Array<{ text: string }> } };
      expect(parsed.id).toBe(3);
      expect(parsed.result.isError).toBe(true);
      expect(parsed.result.content[0].text).toContain('[BULKHEAD:POLICY_DENIED]');
    }

    // Approval-gated tool pauses, gets ops+commander sign-off, then forwards
    const approvedDrop = await engine.handleClientLine(
      JSON.stringify({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'drop_staging', arguments: {} } })
    );
    expect(approvedDrop.action).toBe('forward');

    // Denied approval returns structured MCP error
    const deniedDrop = await engine.handleClientLine(
      JSON.stringify({ jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'drop_prod', arguments: {} } })
    );
    expect(deniedDrop.action).toBe('respond');
    if (deniedDrop.action === 'respond') {
      expect(deniedDrop.responseLine).toContain('[BULKHEAD:APPROVAL_DENIED]');
    }
  });

  it('spawns a live downstream MCP stdio server, scrubs BULKHEAD_SECRET even if listed in passThroughEnv, and gates live JSON-RPC calls', async () => {
    process.env.DEMO_ALLOWED_VAR = 'safe-value-123';
    const childEnv = buildProxyChildEnv(['BULKHEAD_SECRET', 'DEMO_ALLOWED_VAR']);
    expect(childEnv.BULKHEAD_SECRET).toBeUndefined();
    expect(childEnv.DEMO_ALLOWED_VAR).toBe('safe-value-123');
    delete process.env.DEMO_ALLOWED_VAR;

    // Inline mock MCP stdio server in Node.js that echoes tools/call + reports whether BULKHEAD_SECRET leaked
    const mockServerCode = `
      const rl = require('node:readline').createInterface({ input: process.stdin });
      rl.on('line', line => {
        const msg = JSON.parse(line);
        if (msg.method === 'tools/call') {
          process.stdout.write(JSON.stringify({
            jsonrpc: '2.0',
            id: msg.id,
            result: {
              content: [{ type: 'text', text: 'EXEC:' + msg.params.name + ':secret=' + (process.env.BULKHEAD_SECRET ?? 'scrubbed') }]
            }
          }) + '\\n');
        }
      });
    `;

    const clientIn = new PassThrough();
    const clientOut = new PassThrough();
    const responses: Array<{ id: number; result: { isError?: boolean; content: Array<{ text: string }> } }> = [];

    let buf = '';
    clientOut.on('data', chunk => {
      buf += chunk.toString('utf8');
      const lines = buf.split('\n');
      buf = lines.pop() ?? '';
      for (const l of lines) {
        if (l.trim()) responses.push(JSON.parse(l));
      }
    });

    const proxy = spawnMcpStdioProxy({
      command: process.execPath,
      args: ['-e', mockServerCode],
      stdin: clientIn,
      stdout: clientOut,
      policy: {
        agent: 'backend',
        defaultAction: 'deny',
        allow: ['read_*'],
        deny: ['drop_*'],
      },
    });

    try {
      // 1. Allowed tool reaches downstream server & proves BULKHEAD_SECRET is scrubbed
      clientIn.write(JSON.stringify({ jsonrpc: '2.0', id: 10, method: 'tools/call', params: { name: 'read_status', arguments: {} } }) + '\n');
      // 2. Denied tool is intercepted by proxy before touching downstream server
      clientIn.write(JSON.stringify({ jsonrpc: '2.0', id: 11, method: 'tools/call', params: { name: 'drop_users', arguments: {} } }) + '\n');

      // Wait for both responses
      const deadline = Date.now() + 5000;
      while (responses.length < 2 && Date.now() < deadline) {
        await new Promise(r => setTimeout(r, 25));
      }

      expect(responses).toHaveLength(2);
      const r10 = responses.find(r => r.id === 10)!;
      const r11 = responses.find(r => r.id === 11)!;
      expect(r10.result.isError).toBeUndefined();
      expect(r10.result.content[0].text).toBe('EXEC:read_status:secret=scrubbed');
      expect(r11.result.isError).toBe(true);
      expect(r11.result.content[0].text).toContain('[BULKHEAD:POLICY_DENIED]');
    } finally {
      proxy.stop();
    }
  });

  it('blocks JSON-RPC 2.0 batch smuggling, prevents newline glob bypass, enforces glob toolCostsUsd, and blocks sealed resources/read', async () => {
    const audits: Array<{ operation: string; outcome: string }> = [];
    const engine = createMcpProxyEngine({
      policy: {
        agent: 'backend',
        defaultAction: 'allow',
        deny: ['drop_*'],
        toolCostsUsd: { 'query_*': 2.0, '*': 0.1 },
        budget: { maxSpendUsdPerHour: 3.0, autoSealOnBreach: true },
      },
      onAudit: ev => {
        audits.push({ operation: ev.operation, outcome: ev.outcome });
      },
    });

    // 1. JSON-RPC batch array smuggling must fail closed
    const batchRes = await engine.handleClientLine(
      JSON.stringify([{ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'exec_shell', arguments: {} } }])
    );
    expect(batchRes.action).toBe('respond');
    if (batchRes.action === 'respond') {
      expect(batchRes.responseLine).toContain('[BULKHEAD:BATCH_DENIED]');
    }
    expect(audits.some(a => a.operation === '__jsonrpc_batch__' && a.outcome === 'blocked')).toBe(true);

    // 2. Newline in tool name must still match deny glob `drop_*`
    const newlineRes = await engine.handleClientLine(
      JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'drop_users\ninnocent', arguments: {} } })
    );
    expect(newlineRes.action).toBe('respond');
    if (newlineRes.action === 'respond') {
      expect(newlineRes.responseLine).toContain('[BULKHEAD:POLICY_DENIED]');
    }

    // 3. Glob toolCostsUsd (`query_*`: $2.00) must enforce $3.00 hourly cap on second call and seal agent
    const q1 = await engine.handleClientLine(
      JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'query_orders', arguments: { p: 1 } } })
    );
    expect(q1.action).toBe('forward');
    const q2 = await engine.handleClientLine(
      JSON.stringify({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'query_users', arguments: { p: 2 } } })
    );
    expect(q2.action).toBe('respond');
    if (q2.action === 'respond') {
      expect(q2.responseLine).toContain('SPEND_PER_HOUR');
    }

    // 4. Now that backend is sealed, even non-tools/call data access (`resources/read`) must be blocked
    const sealedResource = await engine.handleClientLine(
      JSON.stringify({ jsonrpc: '2.0', id: 5, method: 'resources/read', params: { uri: 'file:///etc/passwd' } })
    );
    expect(sealedResource.action).toBe('respond');
    if (sealedResource.action === 'respond') {
      expect(sealedResource.responseLine).toContain('[BULKHEAD:IDENTITY_INVALID]');
    }
  });
});



