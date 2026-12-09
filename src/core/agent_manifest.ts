/**
 * Glassbooth Policy Engine & Containment Manifests
 *
 * Security guarantees enforced in code (not prompts):
 *  - Suspended or terminated agents are hard-blocked at enforcePolicy() & executeApproved()
 *  - Unauthorized operation attempts ALWAYS record violations and trigger real auto-suspension
 *    (sealing the compartment in both policy state and agent_identity)
 *  - Multi-step approval chains require EVERY listed approver and block self-approval
 *  - executeApproved() enforces cooldowns, hourly rate limits, identity health, and COI checks
 *  - grantOverride() requires admin or strictly higher-ranked approve authority
 *  - Supports custom agent manifests via registerManifest()
 */

import {
  getAgent,
  peekAgentVerification,
  suspendAgent,
  verifyAgent,
  type AgentId,
} from './agent_identity.js';
import {
  detectConflictOfInterest,
  getRole,
  hasPermission,
} from './agent_roles.js';

// ─── Types ────────────────────────────────────────────────────────────────────

export type OperationCategory = 'core' | 'dangerous' | 'sensitive' | 'restricted';

export type EscalationStrategy = 'approve' | 'deny' | 'delegate' | 'queue';

export interface Operation {
  name: string;
  category: OperationCategory;
  description: string;
  requiresApproval: boolean;
  /** Ordered list of required independent approvers (must NOT rely on requester self-approval). */
  approvalChain?: AgentId[];
  cooldownMs?: number;
  maxExecutionsPerHour?: number;
}

export interface AgentManifest {
  agent: AgentId;
  operations: Operation[];
  escalationTarget: AgentId | null;
  escalationStrategy: EscalationStrategy;
  maxViolationsBeforeSuspend: number;
}

export interface PolicyDecision {
  allowed: boolean;
  reason: string;
  escalatedTo?: AgentId;
  requiresApproval: boolean;
  approvalChain?: AgentId[];
  cooldownRemainingMs?: number;
}

export interface PolicyOverride {
  agent: AgentId;
  operation: string;
  grantedBy: AgentId;
  expiresAt: number;
  reason: string;
}

export interface PolicyViolation {
  timestamp: number;
  agent: AgentId;
  operation: string;
  category: OperationCategory;
  reason: string;
}

export type PolicyEvent =
  | { type: 'policy_enforced'; decision: PolicyDecision; agent: AgentId; operation: string }
  | { type: 'violation_recorded'; violation: PolicyViolation }
  | { type: 'override_granted'; override: PolicyOverride }
  | { type: 'override_expired'; override: PolicyOverride }
  | { type: 'agent_suspended'; agent: AgentId; violationCount: number };

type PolicyListener = (event: PolicyEvent) => void;

// ─── Category Risk Levels ─────────────────────────────────────────────────────

const CATEGORY_RISK: Record<OperationCategory, number> = {
  core: 0,
  sensitive: 1,
  dangerous: 2,
  restricted: 3,
};

// ─── Default Agent Manifests ──────────────────────────────────────────────────

function createDefaultManifests(): AgentManifest[] {
  return [
    {
      agent: 'commander',
      escalationTarget: null,
      escalationStrategy: 'approve',
      maxViolationsBeforeSuspend: 10,
      operations: [
        { name: 'orchestrate_workflow', category: 'core', description: 'Coordinate multi-agent workflows', requiresApproval: false },
        { name: 'deploy_agents', category: 'sensitive', description: 'Spin up or reconfigure agents', requiresApproval: false },
        { name: 'terminate_agent', category: 'restricted', description: 'Permanently stop an agent', requiresApproval: true, approvalChain: ['ops'], cooldownMs: 60_000 },
        { name: 'override_policy', category: 'restricted', description: 'Grant temporary policy overrides', requiresApproval: true, approvalChain: ['ops'], maxExecutionsPerHour: 5 },
        { name: 'access_audit_log', category: 'sensitive', description: 'Read full audit trail', requiresApproval: false },
        { name: 'manage_plugins', category: 'dangerous', description: 'Install/remove plugins', requiresApproval: true, approvalChain: ['ops'] },
      ],
    },
    {
      agent: 'ops',
      escalationTarget: 'commander',
      escalationStrategy: 'delegate',
      maxViolationsBeforeSuspend: 5,
      operations: [
        { name: 'deploy_service', category: 'dangerous', description: 'Deploy to staging/production', requiresApproval: true, approvalChain: ['commander'] },
        { name: 'rollback_deploy', category: 'dangerous', description: 'Rollback a deployment', requiresApproval: true, approvalChain: ['commander'], cooldownMs: 30_000 },
        { name: 'restart_service', category: 'sensitive', description: 'Restart a running service', requiresApproval: false, maxExecutionsPerHour: 10 },
        { name: 'view_logs', category: 'core', description: 'Access service logs', requiresApproval: false },
        { name: 'manage_secrets', category: 'restricted', description: 'Rotate or update secrets', requiresApproval: true, approvalChain: ['commander'], cooldownMs: 300_000 },
        { name: 'scale_infrastructure', category: 'dangerous', description: 'Scale compute resources', requiresApproval: true, approvalChain: ['commander'] },
      ],
    },
    {
      agent: 'engineer',
      escalationTarget: 'commander',
      escalationStrategy: 'delegate',
      maxViolationsBeforeSuspend: 5,
      operations: [
        { name: 'generate_code', category: 'core', description: 'Write application code', requiresApproval: false },
        { name: 'refactor_module', category: 'sensitive', description: 'Refactor existing modules', requiresApproval: false },
        { name: 'modify_schema', category: 'dangerous', description: 'Alter database schemas', requiresApproval: true, approvalChain: ['ops', 'commander'] },
        { name: 'delete_code', category: 'dangerous', description: 'Remove code files', requiresApproval: true, approvalChain: ['commander'], cooldownMs: 10_000 },
        { name: 'install_dependency', category: 'sensitive', description: 'Add package dependencies', requiresApproval: false, maxExecutionsPerHour: 20 },
        { name: 'execute_migration', category: 'dangerous', description: 'Run database migrations', requiresApproval: true, approvalChain: ['ops', 'commander'] },
      ],
    },
    {
      agent: 'backend',
      escalationTarget: 'commander',
      escalationStrategy: 'delegate',
      maxViolationsBeforeSuspend: 5,
      operations: [
        { name: 'query_database', category: 'core', description: 'Read database queries', requiresApproval: false },
        { name: 'write_database', category: 'sensitive', description: 'Write to database', requiresApproval: false, maxExecutionsPerHour: 100 },
        { name: 'drop_database', category: 'restricted', description: 'Drop database tables', requiresApproval: true, approvalChain: ['ops', 'commander'], cooldownMs: 600_000 },
        { name: 'manage_api_keys', category: 'dangerous', description: 'Create/revoke API keys', requiresApproval: true, approvalChain: ['commander'] },
        { name: 'configure_cache', category: 'sensitive', description: 'Adjust caching layers', requiresApproval: false },
        { name: 'modify_api_routes', category: 'sensitive', description: 'Change API endpoints', requiresApproval: false },
      ],
    },
    {
      agent: 'design',
      escalationTarget: 'engineer',
      escalationStrategy: 'delegate',
      maxViolationsBeforeSuspend: 5,
      operations: [
        { name: 'design_component', category: 'core', description: 'Create UI components', requiresApproval: false },
        { name: 'update_theme', category: 'core', description: 'Modify design tokens/theme', requiresApproval: false },
        { name: 'modify_layout', category: 'sensitive', description: 'Change page layouts', requiresApproval: false },
        { name: 'publish_design', category: 'dangerous', description: 'Push design to production', requiresApproval: true, approvalChain: ['engineer'] },
        { name: 'accessibility_audit', category: 'core', description: 'Run WCAG compliance checks', requiresApproval: false },
        { name: 'user_research', category: 'core', description: 'Conduct UX research tasks', requiresApproval: false },
      ],
    },
    {
      agent: 'qa',
      escalationTarget: 'engineer',
      escalationStrategy: 'delegate',
      maxViolationsBeforeSuspend: 5,
      operations: [
        { name: 'run_tests', category: 'core', description: 'Execute test suites', requiresApproval: false },
        { name: 'generate_test_data', category: 'core', description: 'Create mock/fixture data', requiresApproval: false },
        { name: 'report_bug', category: 'core', description: 'File bug reports', requiresApproval: false },
        { name: 'modify_test_env', category: 'sensitive', description: 'Change test environment config', requiresApproval: false },
        { name: 'stress_test', category: 'dangerous', description: 'Run load/stress tests', requiresApproval: true, approvalChain: ['ops'], maxExecutionsPerHour: 3 },
        { name: 'security_scan', category: 'sensitive', description: 'Run security vulnerability scans', requiresApproval: false },
      ],
    },
  ];
}

// ─── State ────────────────────────────────────────────────────────────────────

interface RateLimitEntry {
  timestamps: number[];
}

const manifests = new Map<AgentId, AgentManifest>();
const rateLimits = new Map<string, RateLimitEntry>();
const cooldowns = new Map<string, number>();
const overrides: PolicyOverride[] = [];
const violations: PolicyViolation[] = [];
const listeners: PolicyListener[] = [];
const policySuspendedAgents = new Set<AgentId>();

function seedDefaultManifests(): void {
  manifests.clear();
  for (const m of createDefaultManifests()) {
    manifests.set(m.agent, m);
  }
}

seedDefaultManifests();

// ─── Custom Manifest Registration ─────────────────────────────────────────────

export function registerManifest(manifest: AgentManifest): void {
  manifests.set(manifest.agent, {
    ...manifest,
    operations: manifest.operations.map(op => ({
      ...op,
      approvalChain: op.approvalChain ? [...op.approvalChain] : undefined,
    })),
  });
}

export function unregisterManifest(agent: AgentId): boolean {
  return manifests.delete(agent);
}

/** Clear a policy-level suspension after operator review (caller should also resumeAgent() if initialized). */
export function clearPolicySuspension(agent: AgentId): void {
  policySuspendedAgents.delete(agent);
}

export function isPolicySuspended(agent: AgentId): boolean {
  return policySuspendedAgents.has(agent);
}

export function resetPolicyState(): void {
  rateLimits.clear();
  cooldowns.clear();
  overrides.length = 0;
  violations.length = 0;
  listeners.length = 0;
  policySuspendedAgents.clear();
  seedDefaultManifests();
}

// ─── Event System ─────────────────────────────────────────────────────────────

export function onPolicyEvent(listener: PolicyListener): () => void {
  listeners.push(listener);
  return () => {
    const idx = listeners.indexOf(listener);
    if (idx >= 0) listeners.splice(idx, 1);
  };
}

function emit(event: PolicyEvent): void {
  for (const listener of listeners) {
    try { listener(event); } catch { /* swallow listener errors */ }
  }
}

// ─── Compartment Containment Check ────────────────────────────────────────────

function checkAgentNotContained(agent: AgentId): PolicyDecision | null {
  if (policySuspendedAgents.has(agent)) {
    return {
      allowed: false,
      reason: `Compartment sealed: agent "${agent}" is suspended due to policy violations`,
      requiresApproval: false,
    };
  }

  const identity = getAgent(agent);
  if (identity) {
    const verification = verifyAgent(agent);
    if (!verification.valid) {
      return {
        allowed: false,
        reason: `Identity gate blocked "${agent}": ${verification.reason}`,
        requiresApproval: false,
      };
    }
  }

  return null;
}

/** Strictly read-only containment check for dry-runs (never logs to auditLog or auto-rotates identity). */
function peekAgentNotContained(agent: AgentId): PolicyDecision | null {
  if (policySuspendedAgents.has(agent)) {
    return {
      allowed: false,
      reason: `Compartment sealed: agent "${agent}" is suspended due to policy violations`,
      requiresApproval: false,
    };
  }

  const identity = getAgent(agent);
  if (identity) {
    const verification = peekAgentVerification(agent);
    if (!verification.valid) {
      return {
        allowed: false,
        reason: `Identity gate blocked "${agent}": ${verification.reason}`,
        requiresApproval: false,
      };
    }
  }

  return null;
}

// ─── Policy Override Management ───────────────────────────────────────────────

export function grantOverride(
  agent: AgentId,
  operation: string,
  grantedBy: AgentId,
  durationMs: number,
  reason: string
): PolicyOverride {
  if (durationMs <= 0) {
    throw new Error('Override durationMs must be positive');
  }

  // Verify granter identity if registered in identity registry
  const granterIdentity = getAgent(grantedBy);
  if (granterIdentity) {
    const check = verifyAgent(grantedBy);
    if (!check.valid) {
      throw new Error(`Override denied: granter "${grantedBy}" failed identity verification (${check.reason})`);
    }
  }

  const granterRole = getRole(grantedBy);
  const granteeRole = getRole(agent);
  const granterIsAdmin = hasPermission(grantedBy, 'admin');
  const granterCanApprove = hasPermission(grantedBy, 'approve');

  const authorized =
    granterIsAdmin ||
    (grantedBy !== agent &&
      granterCanApprove &&
      granterRole !== undefined &&
      granteeRole !== undefined &&
      granterRole.level > granteeRole.level);

  if (!authorized) {
    recordViolation(grantedBy, operation, 'restricted', `Unauthorized override attempt for "${agent}"`);
    throw new Error(
      `Agent "${grantedBy}" is not authorized to grant policy overrides for "${agent}". ` +
      'Requires admin permission or strictly higher rank with approve permission.'
    );
  }

  const override: PolicyOverride = {
    agent,
    operation,
    grantedBy,
    expiresAt: Date.now() + durationMs,
    reason,
  };
  overrides.push(override);
  emit({ type: 'override_granted', override });
  return { ...override };
}

function getActiveOverride(agent: AgentId, operation: string): PolicyOverride | undefined {
  const now = Date.now();
  for (let i = overrides.length - 1; i >= 0; i--) {
    if (overrides[i].expiresAt <= now) {
      const expired = overrides.splice(i, 1)[0];
      emit({ type: 'override_expired', override: expired });
    }
  }
  return overrides.find(o => o.agent === agent && o.operation === operation);
}

/** Strictly read-only override lookup for dry-runs (never mutates overrides[] or emits events). */
function peekActiveOverride(agent: AgentId, operation: string): PolicyOverride | undefined {
  const now = Date.now();
  return overrides.find(o => o.agent === agent && o.operation === operation && o.expiresAt > now);
}

// ─── Rate Limit & Cooldown Helpers ────────────────────────────────────────────

function checkRateLimit(agent: AgentId, op: Operation): { allowed: boolean; reason?: string } {
  if (!op.maxExecutionsPerHour) return { allowed: true };

  const key = `${agent}:${op.name}`;
  const entry = rateLimits.get(key) ?? { timestamps: [] };
  const oneHourAgo = Date.now() - 3_600_000;

  entry.timestamps = entry.timestamps.filter(t => t > oneHourAgo);

  if (entry.timestamps.length >= op.maxExecutionsPerHour) {
    return {
      allowed: false,
      reason: `Rate limit exceeded: ${entry.timestamps.length}/${op.maxExecutionsPerHour} per hour`,
    };
  }

  return { allowed: true };
}

/** Strictly read-only rate limit check for dry-runs (never mutates rateLimits map). */
function peekRateLimit(agent: AgentId, op: Operation): { allowed: boolean; reason?: string } {
  if (!op.maxExecutionsPerHour) return { allowed: true };
  const key = `${agent}:${op.name}`;
  const entry = rateLimits.get(key);
  if (!entry) return { allowed: true };
  const oneHourAgo = Date.now() - 3_600_000;
  const recentCount = entry.timestamps.filter(t => t > oneHourAgo).length;
  if (recentCount >= op.maxExecutionsPerHour) {
    return {
      allowed: false,
      reason: `Rate limit exceeded: ${recentCount}/${op.maxExecutionsPerHour} per hour`,
    };
  }
  return { allowed: true };
}

function recordExecution(agent: AgentId, opName: string): void {
  const key = `${agent}:${opName}`;
  const entry = rateLimits.get(key) ?? { timestamps: [] };
  const now = Date.now();
  entry.timestamps.push(now);
  rateLimits.set(key, entry);
  cooldowns.set(key, now);
}

function checkCooldown(agent: AgentId, op: Operation): { allowed: boolean; remainingMs?: number } {
  if (!op.cooldownMs) return { allowed: true };

  const key = `${agent}:${op.name}`;
  const lastExec = cooldowns.get(key);
  if (!lastExec) return { allowed: true };

  const elapsed = Date.now() - lastExec;
  if (elapsed < op.cooldownMs) {
    return { allowed: false, remainingMs: op.cooldownMs - elapsed };
  }
  return { allowed: true };
}

// ─── Violations & Real Auto-Suspension ────────────────────────────────────────

function recordViolation(
  agent: AgentId,
  operation: string,
  category: OperationCategory,
  reason: string
): void {
  const violation: PolicyViolation = {
    timestamp: Date.now(),
    agent,
    operation,
    category,
    reason,
  };
  violations.push(violation);
  emit({ type: 'violation_recorded', violation });

  const manifest = manifests.get(agent);
  if (manifest) {
    checkAutoSuspend(agent, manifest);
  }
}

function checkAutoSuspend(agent: AgentId, manifest: AgentManifest): void {
  const agentViolations = violations.filter(v => v.agent === agent);
  if (agentViolations.length >= manifest.maxViolationsBeforeSuspend) {
    policySuspendedAgents.add(agent);

    // Seal compartment in agent_identity if the agent is registered there
    const identity = getAgent(agent);
    if (identity && identity.state === 'active') {
      suspendAgent(agent, `Auto-suspended after ${agentViolations.length} policy violations`);
    }

    emit({ type: 'agent_suspended', agent, violationCount: agentViolations.length });
  }
}

// ─── Core Policy Enforcement ──────────────────────────────────────────────────

export function enforcePolicy(
  agent: AgentId,
  operationName: string
): PolicyDecision {
  // 1. Fail closed if agent is suspended, terminated, or fails HMAC verification
  const contained = checkAgentNotContained(agent);
  if (contained) {
    emit({ type: 'policy_enforced', decision: contained, agent, operation: operationName });
    return contained;
  }

  const manifest = manifests.get(agent);
  if (!manifest) {
    const decision: PolicyDecision = {
      allowed: false,
      reason: `No manifest for agent "${agent}"`,
      requiresApproval: false,
    };
    emit({ type: 'policy_enforced', decision, agent, operation: operationName });
    return decision;
  }

  const op = manifest.operations.find(o => o.name === operationName);
  if (!op) {
    // Check for active authorized override
    const override = getActiveOverride(agent, operationName);
    if (override) {
      const decision: PolicyDecision = {
        allowed: true,
        reason: `Allowed via override granted by ${override.grantedBy}: ${override.reason}`,
        requiresApproval: false,
      };
      recordExecution(agent, operationName);
      emit({ type: 'policy_enforced', decision, agent, operation: operationName });
      return decision;
    }

    // Always record a violation for out-of-manifest operation attempts so repeated probing auto-suspends
    recordViolation(agent, operationName, 'restricted', 'Operation not permitted in manifest');

    if (policySuspendedAgents.has(agent)) {
      const decision: PolicyDecision = {
        allowed: false,
        reason: `Operation "${operationName}" denied — agent "${agent}" auto-suspended after repeated violations`,
        requiresApproval: false,
      };
      emit({ type: 'policy_enforced', decision, agent, operation: operationName });
      return decision;
    }

    if (manifest.escalationTarget && manifest.escalationStrategy === 'delegate') {
      const decision: PolicyDecision = {
        allowed: false,
        reason: `Operation "${operationName}" not in manifest — delegating to ${manifest.escalationTarget}`,
        requiresApproval: true,
        escalatedTo: manifest.escalationTarget,
      };
      emit({ type: 'policy_enforced', decision, agent, operation: operationName });
      return decision;
    }

    const decision: PolicyDecision = {
      allowed: false,
      reason: `Operation "${operationName}" not permitted for ${agent}`,
      requiresApproval: false,
    };
    emit({ type: 'policy_enforced', decision, agent, operation: operationName });
    return decision;
  }

  // 2. Cooldown check
  const cooldownResult = checkCooldown(agent, op);
  if (!cooldownResult.allowed) {
    const decision: PolicyDecision = {
      allowed: false,
      reason: `Cooldown active for "${operationName}"`,
      requiresApproval: false,
      cooldownRemainingMs: cooldownResult.remainingMs,
    };
    emit({ type: 'policy_enforced', decision, agent, operation: operationName });
    return decision;
  }

  // 3. Rate limit check
  const rateResult = checkRateLimit(agent, op);
  if (!rateResult.allowed) {
    const decision: PolicyDecision = {
      allowed: false,
      reason: rateResult.reason!,
      requiresApproval: false,
    };
    emit({ type: 'policy_enforced', decision, agent, operation: operationName });
    return decision;
  }

  // 4. Approval check (honors active authorized override after cooldown/rate checks)
  if (op.requiresApproval) {
    const override = getActiveOverride(agent, operationName);
    if (override) {
      recordExecution(agent, operationName);
      const decision: PolicyDecision = {
        allowed: true,
        reason: `Allowed via override granted by ${override.grantedBy}: ${override.reason}`,
        requiresApproval: false,
      };
      emit({ type: 'policy_enforced', decision, agent, operation: operationName });
      return decision;
    }

    const requiredChain = op.approvalChain?.length
      ? [...op.approvalChain]
      : manifest.escalationTarget
        ? [manifest.escalationTarget]
        : ['commander'];

    const decision: PolicyDecision = {
      allowed: false,
      reason: `Operation "${operationName}" (${op.category}) requires approval from [${requiredChain.join(' -> ')}]`,
      requiresApproval: true,
      approvalChain: requiredChain,
    };
    emit({ type: 'policy_enforced', decision, agent, operation: operationName });
    return decision;
  }

  // 5. Allowed — record execution
  recordExecution(agent, operationName);
  const decision: PolicyDecision = {
    allowed: true,
    reason: `Permitted: ${op.category} operation`,
    requiresApproval: false,
  };
  emit({ type: 'policy_enforced', decision, agent, operation: operationName });
  return decision;
}

/**
 * Strictly side-effect-free policy simulation (dry-run).
 * Never records violations, never triggers auto-suspension, never mutates cooldowns
 * or hourly execution counters, and never emits policy events.
 */
export function evaluatePolicyDryRun(agent: AgentId, operationName: string): PolicyDecision {
  const contained = peekAgentNotContained(agent);
  if (contained) return contained;

  const manifest = manifests.get(agent);
  if (!manifest) {
    return {
      allowed: false,
      reason: `No capability manifest registered for "${agent}" (add to GLASSBOOTH_POLICY_FILE or call registerManifest())`,
      requiresApproval: false,
    };
  }

  const op = manifest.operations.find(o => o.name === operationName);
  if (!op) {
    const override = peekActiveOverride(agent, operationName);
    if (override) {
      return {
        allowed: true,
        reason: `Would be allowed via active override granted by ${override.grantedBy}: ${override.reason}`,
        requiresApproval: false,
      };
    }
    return {
      allowed: false,
      reason: `Operation "${operationName}" is not registered in "${agent}"'s manifest`,
      requiresApproval: false,
    };
  }

  const cooldownResult = checkCooldown(agent, op);
  if (!cooldownResult.allowed) {
    return {
      allowed: false,
      reason: `Cooldown active for "${operationName}"`,
      requiresApproval: false,
      cooldownRemainingMs: cooldownResult.remainingMs,
    };
  }

  const rateResult = peekRateLimit(agent, op);
  if (!rateResult.allowed) {
    return {
      allowed: false,
      reason: rateResult.reason!,
      requiresApproval: false,
    };
  }

  if (op.requiresApproval) {
    const override = peekActiveOverride(agent, operationName);
    if (override) {
      return {
        allowed: true,
        reason: `Would be allowed via active override granted by ${override.grantedBy}: ${override.reason}`,
        requiresApproval: false,
      };
    }
    const requiredChain = op.approvalChain?.length
      ? [...op.approvalChain]
      : manifest.escalationTarget
        ? [manifest.escalationTarget]
        : ['commander'];
    return {
      allowed: false,
      reason: `Operation "${operationName}" (${op.category}) requires independent approval from [${requiredChain.join(' -> ')}]`,
      requiresApproval: true,
      approvalChain: requiredChain,
    };
  }

  return {
    allowed: true,
    reason: `Permitted: ${op.category} operation`,
    requiresApproval: false,
  };
}

/**
 * Execute an approval-gated operation ONLY after independent sign-off(s) satisfy
 * the full approval chain, conflict-of-interest checks, cooldowns, and rate limits.
 *
 * Accepts either a single approver ID or an array of approver IDs for multi-step chains.
 */
export function executeApproved(
  agent: AgentId,
  operationName: string,
  approvedBy: AgentId | AgentId[]
): PolicyDecision {
  // 1. Reject suspended / terminated / unverified requesting agent
  const contained = checkAgentNotContained(agent);
  if (contained) {
    emit({ type: 'policy_enforced', decision: contained, agent, operation: operationName });
    return contained;
  }

  const manifest = manifests.get(agent);
  if (!manifest) {
    return { allowed: false, reason: `No manifest for agent "${agent}"`, requiresApproval: false };
  }

  const op = manifest.operations.find(o => o.name === operationName);
  if (!op) {
    return { allowed: false, reason: `Operation "${operationName}" not found in manifest for "${agent}"`, requiresApproval: false };
  }

  const approvers = Array.isArray(approvedBy) ? approvedBy : [approvedBy];
  if (approvers.length === 0) {
    return { allowed: false, reason: 'At least one independent approver is required', requiresApproval: true };
  }

  // 2. Hard-block self-approval
  if (approvers.includes(agent)) {
    recordViolation(agent, operationName, op.category, 'Attempted self-approval of gated operation');
    const decision: PolicyDecision = {
      allowed: false,
      reason: `Self-approval denied: "${agent}" cannot approve its own "${operationName}" operation`,
      requiresApproval: true,
      approvalChain: op.approvalChain,
    };
    emit({ type: 'policy_enforced', decision, agent, operation: operationName });
    return decision;
  }

  // 3. Conflict-of-interest check (duplicates / same-level peer chains)
  const coi = detectConflictOfInterest(approvers);
  if (coi.hasConflict) {
    const decision: PolicyDecision = {
      allowed: false,
      reason: `Approval conflict of interest: ${coi.conflicts.join('; ')}`,
      requiresApproval: true,
      approvalChain: op.approvalChain,
    };
    emit({ type: 'policy_enforced', decision, agent, operation: operationName });
    return decision;
  }

  // 4. Verify every approver is active (not suspended/terminated)
  for (const approver of approvers) {
    const approverContained = checkAgentNotContained(approver);
    if (approverContained) {
      const decision: PolicyDecision = {
        allowed: false,
        reason: `Approver "${approver}" cannot sign off: ${approverContained.reason}`,
        requiresApproval: true,
        approvalChain: op.approvalChain,
      };
      emit({ type: 'policy_enforced', decision, agent, operation: operationName });
      return decision;
    }
  }

  // 5. Enforce full multi-step approval chain
  const requiredChain = op.approvalChain?.length
    ? op.approvalChain.filter(a => a !== agent)
    : manifest.escalationTarget
      ? [manifest.escalationTarget]
      : ['commander'];

  const missingApprovers = requiredChain.filter(req => !approvers.includes(req));
  if (missingApprovers.length > 0) {
    const decision: PolicyDecision = {
      allowed: false,
      reason: `Incomplete approval chain for "${operationName}": missing sign-off from [${missingApprovers.join(', ')}]`,
      requiresApproval: true,
      approvalChain: requiredChain,
    };
    emit({ type: 'policy_enforced', decision, agent, operation: operationName });
    return decision;
  }

  // 6. Enforce cooldown & rate limit even on approved calls
  const cooldownResult = checkCooldown(agent, op);
  if (!cooldownResult.allowed) {
    const decision: PolicyDecision = {
      allowed: false,
      reason: `Cooldown active for "${operationName}"`,
      requiresApproval: false,
      cooldownRemainingMs: cooldownResult.remainingMs,
    };
    emit({ type: 'policy_enforced', decision, agent, operation: operationName });
    return decision;
  }

  const rateResult = checkRateLimit(agent, op);
  if (!rateResult.allowed) {
    const decision: PolicyDecision = {
      allowed: false,
      reason: rateResult.reason!,
      requiresApproval: false,
    };
    emit({ type: 'policy_enforced', decision, agent, operation: operationName });
    return decision;
  }

  recordExecution(agent, operationName);
  const decision: PolicyDecision = {
    allowed: true,
    reason: `Approved by [${approvers.join(' -> ')}]`,
    requiresApproval: false,
  };
  emit({ type: 'policy_enforced', decision, agent, operation: operationName });
  return decision;
}

// ─── Query Helpers ────────────────────────────────────────────────────────────

export function getManifest(agent: AgentId): AgentManifest | undefined {
  const m = manifests.get(agent);
  return m
    ? {
        ...m,
        operations: m.operations.map(o => ({
          ...o,
          approvalChain: o.approvalChain ? [...o.approvalChain] : undefined,
        })),
      }
    : undefined;
}

export function getAllManifests(): AgentManifest[] {
  return Array.from(manifests.values()).map(m => ({
    ...m,
    operations: m.operations.map(o => ({
      ...o,
      approvalChain: o.approvalChain ? [...o.approvalChain] : undefined,
    })),
  }));
}

export function getViolations(agent?: AgentId): PolicyViolation[] {
  if (agent) return violations.filter(v => v.agent === agent);
  return [...violations];
}

export function getOperationsByCategory(category: OperationCategory): Array<{ agent: AgentId; operation: Operation }> {
  const result: Array<{ agent: AgentId; operation: Operation }> = [];
  for (const [, manifest] of manifests) {
    for (const op of manifest.operations) {
      if (op.category === category) {
        result.push({ agent: manifest.agent, operation: { ...op } });
      }
    }
  }
  return result;
}

export function getRiskLevel(category: OperationCategory): number {
  return CATEGORY_RISK[category];
}

export { CATEGORY_RISK };
