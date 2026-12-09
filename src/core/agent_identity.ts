/**
 * Glassbooth Agent Identity System
 *
 * Cryptographic agent identity, compartmentalized lifecycle management,
 * key rotation, mutual verification, and ring-buffered audit logging.
 *
 * Security controls:
 *  - Requires GLASSBOOTH_SECRET environment variable (minimum 32 characters)
 *  - HMAC-SHA256 signatures verified via crypto.timingSafeEqual
 *  - Defensive copies returned to callers so internal registry state cannot be mutated
 *  - Strict agent ID validation and lifecycle state transitions
 */

import { createHmac, randomUUID, timingSafeEqual } from 'node:crypto';

// ─── Types ────────────────────────────────────────────────────────────────────

export const DEFAULT_AGENT_IDS = [
  'commander',
  'ops',
  'engineer',
  'backend',
  'design',
  'qa',
] as const;

export type DefaultAgentId = (typeof DEFAULT_AGENT_IDS)[number];

/** Any non-empty agent identifier matching /^[a-zA-Z0-9._-]+$/. */
export type AgentId = string;

/** Alias preserved for readability across modules. */
export type AgentName = AgentId;

export type LifecycleState = 'idle' | 'active' | 'suspended' | 'terminated';

export interface AgentIdentity {
  id: string;                   // UUID v4
  name: AgentId;
  signature: string;            // HMAC-SHA256 hex digest
  createdAt: number;            // epoch ms
  expiresAt: number;            // epoch ms — identity rotation TTL
  state: LifecycleState;
  lastHeartbeat: number;        // epoch ms
  version: number;              // incremented on rotation
  parentId: string | null;      // for delegated sub-agents
  metadata: Record<string, unknown>;
}

export interface IdentityAuditEntry {
  timestamp: number;
  agentName: AgentId;
  action: 'initialize' | 'verify' | 'rotate' | 'suspend' | 'resume' | 'terminate' | 'heartbeat';
  success: boolean;
  detail: string;
}

export interface IdentityConfig {
  ttlMs: number;                // identity expiry (default 24h)
  heartbeatIntervalMs: number;  // expected heartbeat frequency
  maxAuditEntries: number;      // ring buffer size
  rotateOnExpiry: boolean;      // auto-rotate when TTL expires
}

// ─── Constants ────────────────────────────────────────────────────────────────

export const AGENT_ID_PATTERN = /^[a-zA-Z0-9._-]{1,64}$/;

const DEFAULT_CONFIG: IdentityConfig = {
  ttlMs: 24 * 60 * 60 * 1000,   // 24 hours
  heartbeatIntervalMs: 30_000,  // 30 seconds
  maxAuditEntries: 1000,
  rotateOnExpiry: true,
};

// ─── State ────────────────────────────────────────────────────────────────────

const agentRegistry = new Map<AgentId, AgentIdentity>();
const auditLog: IdentityAuditEntry[] = [];
let config: IdentityConfig = { ...DEFAULT_CONFIG };

// ─── Validation & Secret Management ──────────────────────────────────────────

function assertValidAgentId(name: AgentId): void {
  if (!name || !AGENT_ID_PATTERN.test(name)) {
    throw new Error(
      `Invalid agent ID "${name}". Must be 1-64 characters matching /^[a-zA-Z0-9._-]+$/.`
    );
  }
}

function getSecret(): string {
  const secret = process.env.GLASSBOOTH_SECRET;
  if (!secret || secret.length < 32) {
    throw new Error(
      'GLASSBOOTH_SECRET environment variable must be set (min 32 characters). ' +
      'Generate one with: node -e "console.log(require(\'crypto\').randomBytes(64).toString(\'hex\'))"'
    );
  }
  return secret;
}

// ─── Cryptographic Signature (HMAC-SHA256) ────────────────────────────────────

function generateSignature(agentName: AgentId, agentId: string, timestamp: number): string {
  const secret = getSecret();
  const payload = `${agentName}:${agentId}:${timestamp}`;
  return createHmac('sha256', secret).update(payload).digest('hex');
}

function verifySignature(identity: AgentIdentity): boolean {
  try {
    const expected = generateSignature(identity.name, identity.id, identity.createdAt);
    const expectedBuf = Buffer.from(expected, 'hex');
    const actualBuf = Buffer.from(identity.signature, 'hex');
    if (expectedBuf.length !== actualBuf.length) return false;
    return timingSafeEqual(expectedBuf, actualBuf);
  } catch {
    return false;
  }
}

// ─── Audit ────────────────────────────────────────────────────────────────────

function audit(
  agentName: AgentId,
  action: IdentityAuditEntry['action'],
  success: boolean,
  detail: string
): void {
  const entry: IdentityAuditEntry = {
    timestamp: Date.now(),
    agentName,
    action,
    success,
    detail,
  };
  auditLog.push(entry);
  if (auditLog.length > config.maxAuditEntries) {
    auditLog.splice(0, auditLog.length - config.maxAuditEntries);
  }
}

// ─── Public API ───────────────────────────────────────────────────────────────

export function configure(overrides: Partial<IdentityConfig>): void {
  config = { ...config, ...overrides };
}

function cloneIdentity(identity: AgentIdentity): AgentIdentity {
  return {
    ...identity,
    metadata: structuredClone(identity.metadata),
  };
}

export function initializeAgent(
  name: AgentId,
  metadata: Record<string, unknown> = {},
  parentId: string | null = null
): AgentIdentity {
  assertValidAgentId(name);

  if (agentRegistry.has(name) && agentRegistry.get(name)!.state !== 'terminated') {
    const existing = agentRegistry.get(name)!;
    audit(name, 'initialize', false, `Agent already active (id=${existing.id})`);
    throw new Error(`Agent "${name}" is already initialized and not terminated.`);
  }

  const now = Date.now();
  const id = randomUUID();
  const signature = generateSignature(name, id, now);

  const identity: AgentIdentity = {
    id,
    name,
    signature,
    createdAt: now,
    expiresAt: now + config.ttlMs,
    state: 'active',
    lastHeartbeat: now,
    version: (agentRegistry.get(name)?.version ?? 0) + 1,
    parentId,
    metadata: structuredClone(metadata),
  };

  agentRegistry.set(name, identity);
  audit(name, 'initialize', true, `Initialized v${identity.version} (id=${id})`);
  return cloneIdentity(identity);
}

export function verifyAgent(name: AgentId): { valid: boolean; reason?: string } {
  const identity = agentRegistry.get(name);

  if (!identity) {
    audit(name, 'verify', false, 'Not found in registry');
    return { valid: false, reason: 'Agent not found in registry' };
  }

  if (identity.state === 'terminated') {
    audit(name, 'verify', false, 'Agent is terminated');
    return { valid: false, reason: 'Agent is terminated' };
  }

  if (identity.state === 'suspended') {
    audit(name, 'verify', false, 'Agent is suspended');
    return { valid: false, reason: 'Agent is suspended' };
  }

  if (Date.now() > identity.expiresAt) {
    if (config.rotateOnExpiry) {
      rotateIdentity(name);
      audit(name, 'verify', true, 'Identity expired — auto-rotated');
      return { valid: true, reason: 'Identity was expired and auto-rotated' };
    }
    audit(name, 'verify', false, 'Identity expired');
    return { valid: false, reason: 'Identity expired — rotation disabled' };
  }

  if (!verifySignature(identity)) {
    audit(name, 'verify', false, 'Signature verification failed — possible tampering');
    return { valid: false, reason: 'Signature verification failed' };
  }

  audit(name, 'verify', true, 'Valid');
  return { valid: true };
}

/**
 * Strictly read-only identity check for policy dry-runs.
 * Never writes to `auditLog` and never auto-rotates expired identities.
 */
export function peekAgentVerification(name: AgentId): { valid: boolean; reason?: string } {
  const identity = agentRegistry.get(name);
  if (!identity) return { valid: false, reason: 'Agent not found in registry' };
  if (identity.state === 'terminated') return { valid: false, reason: 'Agent is terminated' };
  if (identity.state === 'suspended') return { valid: false, reason: 'Agent is suspended' };
  if (Date.now() > identity.expiresAt) {
    return config.rotateOnExpiry
      ? { valid: true, reason: 'Identity expired (would auto-rotate on live execution)' }
      : { valid: false, reason: 'Identity expired — rotation disabled' };
  }
  if (!verifySignature(identity)) {
    return { valid: false, reason: 'Signature verification failed' };
  }
  return { valid: true };
}

/**
 * Mutual verification: Agent A verifies Agent B before inter-agent communication.
 */
export function verifyMutual(fromAgent: AgentId, toAgent: AgentId): {
  trusted: boolean;
  reason?: string;
} {
  const fromResult = verifyAgent(fromAgent);
  if (!fromResult.valid) {
    return { trusted: false, reason: `Source agent invalid: ${fromResult.reason}` };
  }

  const toResult = verifyAgent(toAgent);
  if (!toResult.valid) {
    return { trusted: false, reason: `Target agent invalid: ${toResult.reason}` };
  }

  return { trusted: true };
}

export function rotateIdentity(name: AgentId): AgentIdentity {
  const existing = agentRegistry.get(name);
  if (!existing) {
    throw new Error(`Cannot rotate: agent "${name}" not found`);
  }
  if (existing.state === 'terminated') {
    throw new Error(`Cannot rotate: agent "${name}" is terminated`);
  }
  if (existing.state === 'suspended') {
    throw new Error(`Cannot rotate: agent "${name}" is suspended`);
  }

  const prevState = existing.state;
  const metadata = { ...existing.metadata, previousId: existing.id };
  existing.state = 'terminated';
  try {
    const rotated = initializeAgent(name, metadata, existing.parentId);
    audit(name, 'rotate', true, `Rotated from v${existing.version} to v${rotated.version}`);
    return rotated;
  } catch (err) {
    existing.state = prevState;
    throw err;
  }
}

export function suspendAgent(name: AgentId, reason = 'Suspended by operator or policy'): void {
  const identity = agentRegistry.get(name);
  if (!identity) throw new Error(`Agent "${name}" not found`);
  if (identity.state === 'terminated') throw new Error(`Agent "${name}" is terminated`);

  identity.state = 'suspended';
  audit(name, 'suspend', true, `${reason} (id=${identity.id})`);
}

export function resumeAgent(name: AgentId): void {
  const identity = agentRegistry.get(name);
  if (!identity) throw new Error(`Agent "${name}" not found`);
  if (identity.state !== 'suspended') throw new Error(`Agent "${name}" is not suspended`);

  identity.state = 'active';
  identity.lastHeartbeat = Date.now();
  audit(name, 'resume', true, `Resumed (id=${identity.id})`);
}

export function terminateAgent(name: AgentId): void {
  const identity = agentRegistry.get(name);
  if (!identity) throw new Error(`Agent "${name}" not found`);

  identity.state = 'terminated';
  audit(name, 'terminate', true, `Terminated (id=${identity.id}, v${identity.version})`);
}

export function heartbeat(name: AgentId): void {
  const identity = agentRegistry.get(name);
  if (!identity || identity.state !== 'active') return;

  identity.lastHeartbeat = Date.now();
  audit(name, 'heartbeat', true, 'Heartbeat received');
}

export function getAgent(name: AgentId): AgentIdentity | undefined {
  const identity = agentRegistry.get(name);
  return identity ? cloneIdentity(identity) : undefined;
}

export function getAllAgents(): AgentIdentity[] {
  return Array.from(agentRegistry.values()).map(cloneIdentity);
}

export function getAuditLog(filter?: { agentName?: AgentId; action?: IdentityAuditEntry['action'] }): IdentityAuditEntry[] {
  if (!filter) return [...auditLog];
  return auditLog.filter(entry =>
    (!filter.agentName || entry.agentName === filter.agentName) &&
    (!filter.action || entry.action === filter.action)
  );
}

export function isHealthy(name: AgentId): boolean {
  const identity = agentRegistry.get(name);
  if (!identity || identity.state !== 'active') return false;
  return (Date.now() - identity.lastHeartbeat) < config.heartbeatIntervalMs * 3;
}

/** Reset registry, audit log, and config back to defaults (useful for isolated tests). */
export function resetIdentityState(): void {
  agentRegistry.clear();
  auditLog.length = 0;
  config = { ...DEFAULT_CONFIG };
}

export { DEFAULT_CONFIG };
