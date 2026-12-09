/**
 * Glassbooth Agent Roles — Configurable RBAC, Skills & Workload Routing
 *
 * Ships with 6 clean functional default presets (commander, ops, engineer,
 * backend, design, qa) while allowing callers to register arbitrary custom
 * agents via registerRole().
 */

import type { AgentId } from './agent_identity.js';

// ─── Types ────────────────────────────────────────────────────────────────────

export type PermissionScope =
  | 'read' | 'write' | 'execute' | 'delete'
  | 'deploy' | 'approve' | 'admin' | 'audit';

export type SkillDomain =
  | 'typescript' | 'react' | 'node' | 'database' | 'devops'
  | 'testing' | 'security' | 'ux' | 'api' | 'infrastructure'
  | 'orchestration' | 'documentation' | 'code-review' | 'debugging'
  | (string & {});

export type Proficiency = 'novice' | 'intermediate' | 'advanced' | 'expert';

export interface Skill {
  domain: SkillDomain;
  proficiency: Proficiency;
  description: string;
}

export interface AgentRole {
  agent: AgentId;
  title: string;
  level: number;                           // 0-100 hierarchical access
  permissions: PermissionScope[];
  skills: Skill[];
  canApproveFor: AgentId[];                // which agents this role can approve
  reportsTo: AgentId | null;               // direct supervisor
  maxConcurrentTasks: number;
  currentTaskCount: number;
}

export interface TemporaryGrant {
  agent: AgentId;
  permission: PermissionScope;
  grantedBy: AgentId;
  expiresAt: number;
  reason: string;
}

export interface DelegationResult {
  allowed: boolean;
  reason: string;
  conflictOfInterest?: boolean;
}

// ─── Proficiency Weights ──────────────────────────────────────────────────────

const PROFICIENCY_WEIGHT: Record<Proficiency, number> = {
  novice: 1,
  intermediate: 2,
  advanced: 3,
  expert: 4,
};

// ─── Default Functional Presets ───────────────────────────────────────────────

function createDefaultRoles(): AgentRole[] {
  return [
    {
      agent: 'commander',
      title: 'Orchestrator & Authority',
      level: 100,
      permissions: ['read', 'write', 'execute', 'delete', 'deploy', 'approve', 'admin', 'audit'],
      skills: [
        { domain: 'orchestration', proficiency: 'expert', description: 'Multi-agent workflow coordination' },
        { domain: 'security', proficiency: 'advanced', description: 'Policy enforcement and access control' },
        { domain: 'infrastructure', proficiency: 'advanced', description: 'System architecture decisions' },
        { domain: 'code-review', proficiency: 'expert', description: 'Cross-domain code review authority' },
        { domain: 'debugging', proficiency: 'advanced', description: 'Root cause analysis across systems' },
      ],
      canApproveFor: ['ops', 'engineer', 'backend', 'design', 'qa'],
      reportsTo: null,
      maxConcurrentTasks: 10,
      currentTaskCount: 0,
    },
    {
      agent: 'ops',
      title: 'DevOps & Release Lead',
      level: 80,
      permissions: ['read', 'write', 'execute', 'deploy', 'approve', 'audit'],
      skills: [
        { domain: 'devops', proficiency: 'expert', description: 'CI/CD pipelines and deployment' },
        { domain: 'infrastructure', proficiency: 'expert', description: 'Cloud and container orchestration' },
        { domain: 'security', proficiency: 'advanced', description: 'Secret management and network security' },
        { domain: 'node', proficiency: 'intermediate', description: 'Node.js runtime configuration' },
        { domain: 'debugging', proficiency: 'advanced', description: 'Infrastructure debugging and monitoring' },
      ],
      canApproveFor: ['engineer', 'backend', 'qa'],
      reportsTo: 'commander',
      maxConcurrentTasks: 5,
      currentTaskCount: 0,
    },
    {
      agent: 'engineer',
      title: 'Application Engineer',
      level: 70,
      permissions: ['read', 'write', 'execute', 'approve'],
      skills: [
        { domain: 'typescript', proficiency: 'expert', description: 'TypeScript architecture and advanced types' },
        { domain: 'react', proficiency: 'expert', description: 'React component design and state management' },
        { domain: 'node', proficiency: 'advanced', description: 'Node.js backend development' },
        { domain: 'api', proficiency: 'advanced', description: 'REST and GraphQL API design' },
        { domain: 'code-review', proficiency: 'advanced', description: 'TypeScript/React code review' },
        { domain: 'testing', proficiency: 'intermediate', description: 'Unit and integration testing' },
      ],
      canApproveFor: ['design', 'qa'],
      reportsTo: 'commander',
      maxConcurrentTasks: 8,
      currentTaskCount: 0,
    },
    {
      agent: 'backend',
      title: 'Backend & Data Engineer',
      level: 70,
      permissions: ['read', 'write', 'execute'],
      skills: [
        { domain: 'database', proficiency: 'expert', description: 'Database design, optimization, migrations' },
        { domain: 'node', proficiency: 'expert', description: 'Node.js server architecture' },
        { domain: 'api', proficiency: 'expert', description: 'API design and microservices' },
        { domain: 'security', proficiency: 'intermediate', description: 'API security and authentication' },
        { domain: 'debugging', proficiency: 'advanced', description: 'Backend performance debugging' },
        { domain: 'infrastructure', proficiency: 'intermediate', description: 'Database infrastructure' },
      ],
      canApproveFor: [],
      reportsTo: 'commander',
      maxConcurrentTasks: 6,
      currentTaskCount: 0,
    },
    {
      agent: 'design',
      title: 'UX & Interface Designer',
      level: 60,
      permissions: ['read', 'write'],
      skills: [
        { domain: 'ux', proficiency: 'expert', description: 'User experience design and research' },
        { domain: 'react', proficiency: 'advanced', description: 'React UI component implementation' },
        { domain: 'typescript', proficiency: 'intermediate', description: 'TypeScript for UI components' },
        { domain: 'documentation', proficiency: 'advanced', description: 'Design system documentation' },
        { domain: 'testing', proficiency: 'intermediate', description: 'Visual regression and accessibility testing' },
      ],
      canApproveFor: [],
      reportsTo: 'engineer',
      maxConcurrentTasks: 6,
      currentTaskCount: 0,
    },
    {
      agent: 'qa',
      title: 'Security & QA Auditor',
      level: 60,
      permissions: ['read', 'write', 'execute', 'audit'],
      skills: [
        { domain: 'testing', proficiency: 'expert', description: 'Test strategy, automation, and coverage' },
        { domain: 'security', proficiency: 'advanced', description: 'Security testing and vulnerability scanning' },
        { domain: 'typescript', proficiency: 'intermediate', description: 'TypeScript test code' },
        { domain: 'debugging', proficiency: 'expert', description: 'Bug reproduction and root cause analysis' },
        { domain: 'documentation', proficiency: 'advanced', description: 'Test reports and bug documentation' },
        { domain: 'api', proficiency: 'intermediate', description: 'API testing and contract validation' },
      ],
      canApproveFor: [],
      reportsTo: 'engineer',
      maxConcurrentTasks: 8,
      currentTaskCount: 0,
    },
  ];
}

// ─── Role State ───────────────────────────────────────────────────────────────

const roles = new Map<AgentId, AgentRole>();
const temporaryGrants: TemporaryGrant[] = [];

function seedDefaultRoles(): void {
  roles.clear();
  for (const role of createDefaultRoles()) {
    roles.set(role.agent, role);
  }
}

seedDefaultRoles();

// ─── Custom Agent Role Registration ───────────────────────────────────────────

/** Register or update a custom agent role at runtime. */
export function registerRole(role: Omit<AgentRole, 'currentTaskCount'> & { currentTaskCount?: number }): void {
  if (role.level < 0 || role.level > 100) {
    throw new Error(`Role level must be between 0 and 100 (got ${role.level})`);
  }
  roles.set(role.agent, {
    ...role,
    permissions: [...role.permissions],
    skills: role.skills.map(s => ({ ...s })),
    canApproveFor: [...role.canApproveFor],
    currentTaskCount: role.currentTaskCount ?? 0,
  });
}

export function unregisterRole(agent: AgentId): boolean {
  return roles.delete(agent);
}

export function resetRoleState(): void {
  temporaryGrants.length = 0;
  seedDefaultRoles();
}

// ─── Permission Checks ───────────────────────────────────────────────────────

export function hasPermission(agent: AgentId, permission: PermissionScope): boolean {
  const role = roles.get(agent);
  if (!role) return false;

  if (role.permissions.includes(permission)) return true;

  cleanExpiredGrants();
  return temporaryGrants.some(g => g.agent === agent && g.permission === permission);
}

export function canDelegate(fromAgent: AgentId, toAgent: AgentId): DelegationResult {
  const fromRole = roles.get(fromAgent);
  const toRole = roles.get(toAgent);

  if (!fromRole || !toRole) {
    return { allowed: false, reason: 'One or both agents not found' };
  }

  // Check self-delegation first so conflictOfInterest is properly reported
  if (fromAgent === toAgent) {
    return { allowed: false, reason: 'Self-delegation not permitted', conflictOfInterest: true };
  }

  if (fromRole.level <= toRole.level) {
    return {
      allowed: false,
      reason: `${fromAgent} (level ${fromRole.level}) cannot delegate to ${toAgent} (level ${toRole.level}) — insufficient rank`,
    };
  }

  return {
    allowed: true,
    reason: `${fromAgent} → ${toAgent} delegation permitted (level ${fromRole.level} > ${toRole.level})`,
  };
}

export function verifyRoleAccess(
  agent: AgentId,
  requiredLevel: number,
  requiredPermissions: PermissionScope[] = []
): { granted: boolean; reason: string } {
  const role = roles.get(agent);
  if (!role) return { granted: false, reason: `Agent "${agent}" has no role assigned` };

  if (role.level < requiredLevel) {
    return { granted: false, reason: `Insufficient level: ${role.level} < ${requiredLevel}` };
  }

  const missingPerms = requiredPermissions.filter(p => !hasPermission(agent, p));
  if (missingPerms.length > 0) {
    return { granted: false, reason: `Missing permissions: ${missingPerms.join(', ')}` };
  }

  return { granted: true, reason: 'Access granted' };
}

// ─── Temporary Permission Grants ──────────────────────────────────────────────

export function grantTemporaryPermission(
  agent: AgentId,
  permission: PermissionScope,
  grantedBy: AgentId,
  durationMs: number,
  reason: string
): TemporaryGrant {
  if (durationMs <= 0) {
    throw new Error('Temporary permission durationMs must be positive');
  }
  const granterRole = roles.get(grantedBy);
  const granteeRole = roles.get(agent);
  if (!granterRole || !granteeRole) {
    throw new Error('Granter or grantee agent not found');
  }
  if (granterRole.level <= granteeRole.level) {
    throw new Error(`${grantedBy} cannot grant permissions to ${agent} — insufficient level`);
  }
  if (!granterRole.permissions.includes('approve') && !granterRole.permissions.includes('admin')) {
    throw new Error(`${grantedBy} lacks approve or admin permission to grant temporary permissions`);
  }
  if (!granterRole.permissions.includes(permission)) {
    throw new Error(`${grantedBy} does not have "${permission}" permission to grant`);
  }

  const grant: TemporaryGrant = {
    agent,
    permission,
    grantedBy,
    expiresAt: Date.now() + durationMs,
    reason,
  };

  temporaryGrants.push(grant);
  return { ...grant };
}

function cleanExpiredGrants(): void {
  const now = Date.now();
  for (let i = temporaryGrants.length - 1; i >= 0; i--) {
    if (temporaryGrants[i].expiresAt <= now) {
      temporaryGrants.splice(i, 1);
    }
  }
}

// ─── Skill-Based Task Routing ─────────────────────────────────────────────────

export function findBestAgentForSkill(domain: SkillDomain): {
  agent: AgentId;
  skill: Skill;
  availableCapacity: number;
} | null {
  let best: { agent: AgentId; skill: Skill; score: number; capacity: number } | null = null;

  for (const [, role] of roles) {
    const skill = role.skills.find(s => s.domain === domain);
    if (!skill) continue;

    const capacity = role.maxConcurrentTasks - role.currentTaskCount;
    if (capacity <= 0) continue;

    const score = PROFICIENCY_WEIGHT[skill.proficiency] * 10 + capacity;

    if (!best || score > best.score) {
      best = { agent: role.agent, skill, score, capacity };
    }
  }

  if (!best) return null;
  return { agent: best.agent, skill: { ...best.skill }, availableCapacity: best.capacity };
}

export function findAgentsWithSkill(
  domain: SkillDomain,
  minProficiency: Proficiency = 'novice'
): Array<{ agent: AgentId; skill: Skill }> {
  const minWeight = PROFICIENCY_WEIGHT[minProficiency];
  const results: Array<{ agent: AgentId; skill: Skill }> = [];

  for (const [, role] of roles) {
    const skill = role.skills.find(s => s.domain === domain);
    if (skill && PROFICIENCY_WEIGHT[skill.proficiency] >= minWeight) {
      results.push({ agent: role.agent, skill: { ...skill } });
    }
  }

  return results.sort((a, b) =>
    PROFICIENCY_WEIGHT[b.skill.proficiency] - PROFICIENCY_WEIGHT[a.skill.proficiency]
  );
}

export function getCapabilityMatrix(): Record<AgentId, Record<string, Proficiency | null>> {
  const allDomains = new Set<string>([
    'typescript', 'react', 'node', 'database', 'devops',
    'testing', 'security', 'ux', 'api', 'infrastructure',
    'orchestration', 'documentation', 'code-review', 'debugging',
  ]);
  for (const [, role] of roles) {
    for (const skill of role.skills) {
      allDomains.add(skill.domain);
    }
  }

  const matrix: Record<string, Record<string, Proficiency | null>> = {};

  for (const [name, role] of roles) {
    matrix[name] = {};
    for (const domain of allDomains) {
      const skill = role.skills.find(s => s.domain === domain);
      matrix[name][domain] = skill?.proficiency ?? null;
    }
  }

  return matrix;
}

// ─── Workload Management ──────────────────────────────────────────────────────

export function assignTask(agent: AgentId): boolean {
  const role = roles.get(agent);
  if (!role) return false;
  if (role.currentTaskCount >= role.maxConcurrentTasks) return false;

  role.currentTaskCount++;
  return true;
}

export function completeTask(agent: AgentId): boolean {
  const role = roles.get(agent);
  if (!role || role.currentTaskCount <= 0) return false;

  role.currentTaskCount--;
  return true;
}

export function getWorkload(): Array<{ agent: AgentId; current: number; max: number; utilization: number }> {
  return Array.from(roles.values()).map(role => ({
    agent: role.agent,
    current: role.currentTaskCount,
    max: role.maxConcurrentTasks,
    utilization: role.currentTaskCount / role.maxConcurrentTasks,
  }));
}

// ─── Conflict of Interest Detection ───────────────────────────────────────────

export function detectConflictOfInterest(approvalChain: AgentId[]): {
  hasConflict: boolean;
  conflicts: string[];
} {
  const conflicts: string[] = [];

  const seen = new Set<AgentId>();
  for (const agent of approvalChain) {
    if (seen.has(agent)) {
      conflicts.push(`${agent} appears multiple times in approval chain`);
    }
    seen.add(agent);
  }

  for (let i = 0; i < approvalChain.length - 1; i++) {
    const current = roles.get(approvalChain[i]);
    const next = roles.get(approvalChain[i + 1]);
    if (current && next && current.level === next.level) {
      conflicts.push(`${approvalChain[i]} and ${approvalChain[i + 1]} are same level (${current.level}) — peer approval requires supervisor`);
    }
  }

  return { hasConflict: conflicts.length > 0, conflicts };
}

// ─── Query Helpers ────────────────────────────────────────────────────────────

export function getRole(agent: AgentId): AgentRole | undefined {
  const role = roles.get(agent);
  return role
    ? {
        ...role,
        skills: role.skills.map(s => ({ ...s })),
        permissions: [...role.permissions],
        canApproveFor: [...role.canApproveFor],
      }
    : undefined;
}

export function getAllRoles(): AgentRole[] {
  return Array.from(roles.values()).map(r => ({
    ...r,
    skills: r.skills.map(s => ({ ...s })),
    permissions: [...r.permissions],
    canApproveFor: [...r.canApproveFor],
  }));
}

export function getReportingChain(agent: AgentId): AgentId[] {
  const chain: AgentId[] = [agent];
  const visited = new Set<AgentId>([agent]);
  let current = roles.get(agent);
  while (current?.reportsTo && !visited.has(current.reportsTo)) {
    visited.add(current.reportsTo);
    chain.push(current.reportsTo);
    current = roles.get(current.reportsTo);
  }
  return chain;
}

export { PROFICIENCY_WEIGHT };
