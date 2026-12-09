/**
 * Glassbooth Agent Orchestrator — Compartmentalized Multi-Agent Coordinator
 *
 * Manages multi-agent workflow execution under strict containment:
 *  - Workflow modes: sequential, parallel, pipeline, conditional, race
 *  - Skill- and workload-aware task routing
 *  - Mutually authenticated inter-agent messaging
 *  - Workflow state checkpointing
 *  - Per-agent circuit breakers for fault containment
 *  - Explicit approval enforcement (no silent auto-approval)
 *  - Execution tracing spans and structured metrics
 */

import type { AgentId } from './agent_identity.js';
import {
  verifyAgent,
  verifyMutual,
  heartbeat as sendHeartbeat,
  isHealthy,
  getAllAgents,
} from './agent_identity.js';
import { enforcePolicy, executeApproved } from './agent_manifest.js';
import {
  findBestAgentForSkill,
  assignTask,
  completeTask,
  getWorkload,
  hasPermission,
  type SkillDomain,
  type PermissionScope,
} from './agent_roles.js';
import { executeBeforeHooks, executeAfterHooks, executeErrorHooks } from '../plugins/plugin_registry.js';

// ─── Types ────────────────────────────────────────────────────────────────────

export type WorkflowMode = 'sequential' | 'parallel' | 'pipeline' | 'conditional' | 'race';

export type TaskStatus = 'pending' | 'queued' | 'running' | 'completed' | 'failed' | 'cancelled' | 'retrying';

export interface Task {
  id: string;
  name: string;
  description: string;
  assignedTo: AgentId | null;
  requiredSkill?: SkillDomain;
  requiredPermissions?: PermissionScope[];
  /**
   * Explicit approver(s) required when the task operation demands policy approval.
   * Glassbooth never silently auto-approves using `workflow.initiatedBy`.
   */
  approvedBy?: AgentId | AgentId[];
  operation: string;
  input: unknown;
  output?: unknown;
  status: TaskStatus;
  priority: number;                   // 0 (lowest) to 100 (highest)
  createdAt: number;
  startedAt?: number;
  completedAt?: number;
  durationMs?: number;
  retryCount: number;
  maxRetries: number;
  error?: string;
  dependencies?: string[];           // task IDs that must complete first
  metadata: Record<string, unknown>;
}

export interface Workflow {
  id: string;
  name: string;
  description: string;
  mode: WorkflowMode;
  tasks: Task[];
  status: TaskStatus;
  createdAt: number;
  completedAt?: number;
  initiatedBy: AgentId;
  checkpoint?: WorkflowCheckpoint;
  onComplete?: (results: TaskResult[]) => void;
  onError?: (error: Error, task: Task) => void;
}

export interface WorkflowCheckpoint {
  workflowId: string;
  completedTaskIds: string[];
  failedTaskIds: string[];
  state: Record<string, unknown>;
  savedAt: number;
}

export interface TaskResult {
  taskId: string;
  taskName: string;
  agent: AgentId | null;
  status: TaskStatus;
  output: unknown;
  durationMs: number;
  error?: string;
}

export interface AgentMessage {
  id: string;
  from: AgentId;
  to: AgentId;
  channel: string;
  payload: unknown;
  timestamp: number;
  acknowledged: boolean;
  replyTo?: string;
}

export interface CircuitBreakerState {
  agent: AgentId;
  state: 'closed' | 'open' | 'half-open';
  failureCount: number;
  lastFailure: number | null;
  openedAt: number | null;
  halfOpenAttempts: number;
}

export interface OrchestratorMetrics {
  totalWorkflows: number;
  completedWorkflows: number;
  failedWorkflows: number;
  totalTasks: number;
  completedTasks: number;
  failedTasks: number;
  avgWorkflowDurationMs: number;
  avgTaskDurationMs: number;
  messagesSent: number;
  circuitBreakerTrips: number;
  tasksByAgent: Record<AgentId, number>;
}

export interface TraceSpan {
  id: string;
  parentId: string | null;
  name: string;
  agent: AgentId | null;
  startedAt: number;
  endedAt: number | null;
  status: 'running' | 'completed' | 'failed';
  attributes: Record<string, unknown>;
  events: Array<{ name: string; timestamp: number; data?: unknown }>;
}

// ─── Configuration ────────────────────────────────────────────────────────────

export interface OrchestratorConfig {
  maxConcurrentWorkflows: number;
  maxConcurrentTasksPerAgent: number;
  defaultTaskTimeout: number;          // ms
  circuitBreakerThreshold: number;     // failures before opening
  circuitBreakerResetMs: number;       // time before half-open
  enableTracing: boolean;
  checkpointInterval: number;          // ms between checkpoints (0 = disabled)
  taskQueueSize: number;
}

const DEFAULT_CONFIG: OrchestratorConfig = {
  maxConcurrentWorkflows: 10,
  maxConcurrentTasksPerAgent: 3,
  defaultTaskTimeout: 60_000,
  circuitBreakerThreshold: 5,
  circuitBreakerResetMs: 30_000,
  enableTracing: true,
  checkpointInterval: 0,
  taskQueueSize: 100,
};

// ─── Orchestrator ─────────────────────────────────────────────────────────────

export class Orchestrator {
  private config: OrchestratorConfig;
  private workflows = new Map<string, Workflow>();
  private messageQueue: AgentMessage[] = [];
  private messageHandlers = new Map<string, Array<(msg: AgentMessage) => void>>();
  private circuitBreakers = new Map<AgentId, CircuitBreakerState>();
  private traces = new Map<string, TraceSpan[]>();
  private metrics: OrchestratorMetrics;
  private taskExecutors = new Map<string, (input: unknown, agent: AgentId) => Promise<unknown>>();
  private checkpointStore = new Map<string, WorkflowCheckpoint>();

  constructor(config: Partial<OrchestratorConfig> = {}) {
    this.config = { ...DEFAULT_CONFIG, ...config };
    this.metrics = this.initMetrics();
  }

  // ─── Task Executor Registration ───────────────────────────────────────

  /**
   * Register a function that executes a named operation.
   * When the orchestrator encounters a task with this operation name,
   * it calls the registered executor after verifying identity, policy,
   * permissions, and plugin hooks.
   */
  registerExecutor(operation: string, executor: (input: unknown, agent: AgentId) => Promise<unknown>): void {
    this.taskExecutors.set(operation, executor);
  }

  // ─── Workflow Creation ────────────────────────────────────────────────

  createWorkflow(params: {
    name: string;
    description?: string;
    mode: WorkflowMode;
    tasks: Array<Omit<Task, 'id' | 'status' | 'createdAt' | 'retryCount'>>;
    initiatedBy: AgentId;
    onComplete?: (results: TaskResult[]) => void;
    onError?: (error: Error, task: Task) => void;
  }): Workflow {
    const workflowId = `wf-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;

    const tasks: Task[] = params.tasks.map((t, idx) => ({
      ...t,
      id: `${workflowId}-task-${idx}`,
      status: 'pending' as TaskStatus,
      createdAt: Date.now(),
      retryCount: 0,
      maxRetries: t.maxRetries ?? 2,
      priority: t.priority ?? 50,
      metadata: t.metadata ?? {},
    }));

    const workflow: Workflow = {
      id: workflowId,
      name: params.name,
      description: params.description ?? '',
      mode: params.mode,
      tasks,
      status: 'pending',
      createdAt: Date.now(),
      initiatedBy: params.initiatedBy,
      onComplete: params.onComplete,
      onError: params.onError,
    };

    this.workflows.set(workflowId, workflow);
    this.metrics.totalWorkflows++;
    return workflow;
  }

  // ─── Workflow Execution ───────────────────────────────────────────────

  async executeWorkflow(workflowId: string): Promise<TaskResult[]> {
    const workflow = this.workflows.get(workflowId);
    if (!workflow) throw new Error(`Workflow "${workflowId}" not found`);

    // Verify initiating agent
    const initiatorCheck = verifyAgent(workflow.initiatedBy);
    if (!initiatorCheck.valid) {
      throw new Error(`Initiating agent "${workflow.initiatedBy}" invalid: ${initiatorCheck.reason}`);
    }

    workflow.status = 'running';
    const traceId = this.startTrace(workflowId, workflow.name, workflow.initiatedBy);

    try {
      let results: TaskResult[];

      switch (workflow.mode) {
        case 'sequential':
          results = await this.executeSequential(workflow, traceId);
          break;
        case 'parallel':
          results = await this.executeParallel(workflow, traceId);
          break;
        case 'pipeline':
          results = await this.executePipeline(workflow, traceId);
          break;
        case 'race':
          results = await this.executeRace(workflow, traceId);
          break;
        case 'conditional':
          results = await this.executeConditional(workflow, traceId);
          break;
        default:
          throw new Error(`Unknown workflow mode: ${workflow.mode}`);
      }

      workflow.status = 'completed';
      workflow.completedAt = Date.now();
      this.metrics.completedWorkflows++;

      if (workflow.onComplete) {
        workflow.onComplete(results);
      }

      this.endTrace(traceId, 'completed');
      return results;
    } catch (err) {
      workflow.status = 'failed';
      this.metrics.failedWorkflows++;
      this.endTrace(traceId, 'failed');
      throw err;
    }
  }

  private async executeSequential(workflow: Workflow, traceId: string): Promise<TaskResult[]> {
    const results: TaskResult[] = [];

    for (const task of workflow.tasks) {
      if (task.dependencies?.length) {
        const allDepsCompleted = task.dependencies.every(
          depId => results.find(r => r.taskId === depId)?.status === 'completed'
        );
        if (!allDepsCompleted) {
          results.push(this.createFailedResult(task, 'Dependency not satisfied'));
          continue;
        }
      }

      const result = await this.executeTask(task, workflow, traceId);
      results.push(result);

      if (result.status === 'failed') {
        if (workflow.onError) {
          workflow.onError(new Error(result.error ?? 'Task failed'), task);
        }
        break;
      }
    }

    return results;
  }

  private async executeParallel(workflow: Workflow, traceId: string): Promise<TaskResult[]> {
    const promises = workflow.tasks.map(task => this.executeTask(task, workflow, traceId));
    return Promise.all(promises);
  }

  private async executePipeline(workflow: Workflow, traceId: string): Promise<TaskResult[]> {
    const results: TaskResult[] = [];
    let pipelineInput: unknown = undefined;

    for (const task of workflow.tasks) {
      if (pipelineInput !== undefined) {
        task.input = pipelineInput;
      }

      const result = await this.executeTask(task, workflow, traceId);
      results.push(result);

      if (result.status === 'failed') {
        if (workflow.onError) {
          workflow.onError(new Error(result.error ?? 'Pipeline stage failed'), task);
        }
        break;
      }

      pipelineInput = result.output;
    }

    return results;
  }

  private async executeRace(workflow: Workflow, traceId: string): Promise<TaskResult[]> {
    const promises = workflow.tasks.map(task =>
      this.executeTask(task, workflow, traceId).then(result => {
        if (result.status === 'completed') return result;
        throw new Error(result.error ?? 'Task failed');
      })
    );

    try {
      const winner = await Promise.any(promises);
      for (const task of workflow.tasks) {
        if (task.status === 'running' || task.status === 'pending') {
          task.status = 'cancelled';
        }
      }
      return [winner];
    } catch {
      return workflow.tasks.map(t => this.createFailedResult(t, 'All race participants failed'));
    }
  }

  private async executeConditional(workflow: Workflow, traceId: string): Promise<TaskResult[]> {
    const results: TaskResult[] = [];

    for (const task of workflow.tasks) {
      if (task.metadata.condition) {
        const condition = task.metadata.condition as (results: TaskResult[]) => boolean;
        if (typeof condition === 'function' && !condition(results)) {
          task.status = 'cancelled';
          results.push(this.createFailedResult(task, 'Condition not met — skipped'));
          continue;
        }
      }

      const result = await this.executeTask(task, workflow, traceId);
      results.push(result);
    }

    return results;
  }

  // ─── Task Execution ───────────────────────────────────────────────────

  private async executeTask(task: Task, workflow: Workflow, traceId: string): Promise<TaskResult> {
    this.metrics.totalTasks++;

    // Auto-assign agent if not specified
    if (!task.assignedTo && task.requiredSkill) {
      const best = findBestAgentForSkill(task.requiredSkill);
      if (best) {
        task.assignedTo = best.agent;
      }
    }

    // Fallback to workflow initiator
    if (!task.assignedTo) {
      task.assignedTo = workflow.initiatedBy;
    }

    const agent = task.assignedTo;

    // Circuit breaker check
    const cbState = this.getCircuitBreaker(agent);
    if (cbState.state === 'open') {
      if (Date.now() - (cbState.openedAt ?? 0) > this.config.circuitBreakerResetMs) {
        cbState.state = 'half-open';
        cbState.halfOpenAttempts = 0;
      } else {
        return this.createFailedResult(task, `Circuit breaker open for ${agent}`);
      }
    }

    // Agent verification
    const agentCheck = verifyAgent(agent);
    if (!agentCheck.valid) {
      return this.createFailedResult(task, `Agent verification failed: ${agentCheck.reason}`);
    }

    // Policy enforcement — require explicit task.approvedBy; never auto-approve
    const policy = enforcePolicy(agent, task.operation);
    if (!policy.allowed && policy.requiresApproval) {
      const hasExplicitApproval =
        task.approvedBy !== undefined &&
        (Array.isArray(task.approvedBy) ? task.approvedBy.length > 0 : task.approvedBy.trim().length > 0);

      if (!hasExplicitApproval) {
        return this.createFailedResult(
          task,
          `Policy denied: ${policy.reason} — explicit task.approvedBy required`
        );
      }

      const approvalResult = executeApproved(agent, task.operation, task.approvedBy!);
      if (!approvalResult.allowed) {
        return this.createFailedResult(task, `Policy denied: ${approvalResult.reason}`);
      }
    } else if (!policy.allowed) {
      return this.createFailedResult(task, `Policy denied: ${policy.reason}`);
    }

    // Permission check
    if (task.requiredPermissions) {
      for (const perm of task.requiredPermissions) {
        if (!hasPermission(agent, perm)) {
          return this.createFailedResult(task, `Missing permission: ${perm}`);
        }
      }
    }

    // Plugin before-hooks
    const hookResult = await executeBeforeHooks(agent, task.operation);
    if (!hookResult.proceed) {
      return this.createFailedResult(task, `Blocked by plugin "${hookResult.blockedBy}": ${hookResult.reason}`);
    }

    // Assign task to agent workload
    if (!assignTask(agent)) {
      return this.createFailedResult(task, `Agent ${agent} at max capacity`);
    }

    // Start trace span
    const spanId = this.startSpan(traceId, task.name, agent);

    task.status = 'running';
    task.startedAt = Date.now();

    try {
      const executor = this.taskExecutors.get(task.operation);
      if (!executor) {
        throw new Error(`No executor registered for operation "${task.operation}"`);
      }

      // Execute with timeout and always clear timer handle
      let timeoutHandle: ReturnType<typeof setTimeout> | undefined;
      const output = await Promise.race([
        executor(task.input, agent),
        new Promise<never>((_, reject) => {
          timeoutHandle = setTimeout(
            () => reject(new Error(`Task timeout after ${this.config.defaultTaskTimeout}ms`)),
            this.config.defaultTaskTimeout
          );
        }),
      ]).finally(() => {
        if (timeoutHandle !== undefined) {
          clearTimeout(timeoutHandle);
        }
      });

      task.output = output;
      task.status = 'completed';
      task.completedAt = Date.now();
      task.durationMs = task.completedAt - task.startedAt;

      this.metrics.completedTasks++;
      this.metrics.tasksByAgent[agent] = (this.metrics.tasksByAgent[agent] ?? 0) + 1;

      this.resetCircuitBreaker(agent);
      await executeAfterHooks(agent, task.operation, output);
      sendHeartbeat(agent);
      completeTask(agent);

      this.endSpan(traceId, spanId, 'completed');

      return {
        taskId: task.id,
        taskName: task.name,
        agent,
        status: 'completed',
        output,
        durationMs: task.durationMs,
      };
    } catch (err) {
      const error = err instanceof Error ? err : new Error(String(err));

      completeTask(agent);
      this.recordCircuitBreakerFailure(agent);
      await executeErrorHooks(agent, error);
      this.endSpan(traceId, spanId, 'failed');

      if (task.retryCount < task.maxRetries) {
        task.retryCount++;
        task.status = 'retrying';
        await new Promise(resolve =>
          setTimeout(resolve, 200 * Math.pow(2, task.retryCount))
        );
        return this.executeTask(task, workflow, traceId);
      }

      task.status = 'failed';
      task.error = error.message;
      task.completedAt = Date.now();
      task.durationMs = task.completedAt - (task.startedAt ?? task.createdAt);
      this.metrics.failedTasks++;

      return {
        taskId: task.id,
        taskName: task.name,
        agent,
        status: 'failed',
        output: undefined,
        durationMs: task.durationMs,
        error: error.message,
      };
    }
  }

  // ─── Inter-Agent Messaging ────────────────────────────────────────────

  sendMessage(from: AgentId, to: AgentId, channel: string, payload: unknown, replyTo?: string): AgentMessage {
    const trustCheck = verifyMutual(from, to);
    if (!trustCheck.trusted) {
      throw new Error(`Mutual verification failed: ${trustCheck.reason}`);
    }

    const message: AgentMessage = {
      id: `msg-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
      from,
      to,
      channel,
      payload,
      timestamp: Date.now(),
      acknowledged: false,
      replyTo,
    };

    this.messageQueue.push(message);
    this.metrics.messagesSent++;

    const handlers = this.messageHandlers.get(`${to}:${channel}`) ?? [];
    for (const handler of handlers) {
      try { handler(message); } catch { /* swallow handler errors */ }
    }

    return message;
  }

  onMessage(agent: AgentId, channel: string, handler: (msg: AgentMessage) => void): () => void {
    const key = `${agent}:${channel}`;
    const handlers = this.messageHandlers.get(key) ?? [];
    handlers.push(handler);
    this.messageHandlers.set(key, handlers);

    return () => {
      const idx = handlers.indexOf(handler);
      if (idx >= 0) handlers.splice(idx, 1);
    };
  }

  acknowledgeMessage(messageId: string): void {
    const msg = this.messageQueue.find(m => m.id === messageId);
    if (msg) msg.acknowledged = true;
  }

  getMessages(agent: AgentId, channel?: string, unacknowledgedOnly = false): AgentMessage[] {
    return this.messageQueue.filter(m =>
      m.to === agent &&
      (!channel || m.channel === channel) &&
      (!unacknowledgedOnly || !m.acknowledged)
    );
  }

  // ─── Circuit Breaker ──────────────────────────────────────────────────

  private getCircuitBreaker(agent: AgentId): CircuitBreakerState {
    if (!this.circuitBreakers.has(agent)) {
      this.circuitBreakers.set(agent, {
        agent,
        state: 'closed',
        failureCount: 0,
        lastFailure: null,
        openedAt: null,
        halfOpenAttempts: 0,
      });
    }
    return this.circuitBreakers.get(agent)!;
  }

  private recordCircuitBreakerFailure(agent: AgentId): void {
    const cb = this.getCircuitBreaker(agent);
    cb.failureCount++;
    cb.lastFailure = Date.now();

    if (cb.state === 'half-open') {
      cb.halfOpenAttempts++;
      if (cb.halfOpenAttempts >= 2) {
        cb.state = 'open';
        cb.openedAt = Date.now();
        this.metrics.circuitBreakerTrips++;
      }
    } else if (cb.failureCount >= this.config.circuitBreakerThreshold) {
      cb.state = 'open';
      cb.openedAt = Date.now();
      this.metrics.circuitBreakerTrips++;
    }
  }

  private resetCircuitBreaker(agent: AgentId): void {
    const cb = this.getCircuitBreaker(agent);
    cb.state = 'closed';
    cb.failureCount = 0;
    cb.halfOpenAttempts = 0;
  }

  // ─── Observability: Tracing ───────────────────────────────────────────

  private startTrace(workflowId: string, name: string, agent: AgentId): string {
    if (!this.config.enableTracing) return workflowId;

    const rootSpan: TraceSpan = {
      id: workflowId,
      parentId: null,
      name,
      agent,
      startedAt: Date.now(),
      endedAt: null,
      status: 'running',
      attributes: { type: 'workflow' },
      events: [{ name: 'workflow_started', timestamp: Date.now() }],
    };

    this.traces.set(workflowId, [rootSpan]);
    return workflowId;
  }

  private startSpan(traceId: string, name: string, agent: AgentId | null): string {
    if (!this.config.enableTracing) return '';
    const spans = this.traces.get(traceId);
    if (!spans) return '';

    const span: TraceSpan = {
      id: `span-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      parentId: traceId,
      name,
      agent,
      startedAt: Date.now(),
      endedAt: null,
      status: 'running',
      attributes: {},
      events: [],
    };

    spans.push(span);
    return span.id;
  }

  private endSpan(traceId: string, spanId: string, status: 'completed' | 'failed'): void {
    if (!this.config.enableTracing) return;
    const spans = this.traces.get(traceId);
    const span = spans?.find(s => s.id === spanId);
    if (span) {
      span.endedAt = Date.now();
      span.status = status;
    }
  }

  private endTrace(traceId: string, status: 'completed' | 'failed'): void {
    if (!this.config.enableTracing) return;
    const spans = this.traces.get(traceId);
    const root = spans?.[0];
    if (root) {
      root.endedAt = Date.now();
      root.status = status;
      root.events.push({ name: `workflow_${status}`, timestamp: Date.now() });
    }
  }

  // ─── Checkpointing ───────────────────────────────────────────────────

  checkpoint(workflowId: string): WorkflowCheckpoint {
    const workflow = this.workflows.get(workflowId);
    if (!workflow) throw new Error(`Workflow "${workflowId}" not found`);

    const cp: WorkflowCheckpoint = {
      workflowId,
      completedTaskIds: workflow.tasks.filter(t => t.status === 'completed').map(t => t.id),
      failedTaskIds: workflow.tasks.filter(t => t.status === 'failed').map(t => t.id),
      state: {
        workflowStatus: workflow.status,
        taskOutputs: Object.fromEntries(
          workflow.tasks
            .filter(t => t.output !== undefined)
            .map(t => [t.id, t.output])
        ),
      },
      savedAt: Date.now(),
    };

    this.checkpointStore.set(workflowId, cp);
    workflow.checkpoint = cp;
    return cp;
  }

  restoreCheckpoint(workflowId: string): WorkflowCheckpoint | undefined {
    return this.checkpointStore.get(workflowId);
  }

  // ─── Query Helpers ────────────────────────────────────────────────────

  getWorkflow(id: string): Workflow | undefined {
    return this.workflows.get(id);
  }

  listWorkflows(filter?: { status?: TaskStatus; initiatedBy?: AgentId }): Workflow[] {
    let workflows = Array.from(this.workflows.values());
    if (filter?.status) workflows = workflows.filter(w => w.status === filter.status);
    if (filter?.initiatedBy) workflows = workflows.filter(w => w.initiatedBy === filter.initiatedBy);
    return workflows;
  }

  getTrace(workflowId: string): TraceSpan[] {
    return this.traces.get(workflowId) ?? [];
  }

  getMetrics(): OrchestratorMetrics {
    return { ...this.metrics };
  }

  getSystemHealth(): {
    agents: Array<{ name: AgentId; healthy: boolean; workload: number }>;
    circuitBreakers: CircuitBreakerState[];
    activeWorkflows: number;
    queueDepth: number;
  } {
    const agents = getAllAgents().map(a => ({
      name: a.name,
      healthy: isHealthy(a.name),
      workload: getWorkload().find(w => w.agent === a.name)?.utilization ?? 0,
    }));

    return {
      agents,
      circuitBreakers: Array.from(this.circuitBreakers.values()),
      activeWorkflows: Array.from(this.workflows.values()).filter(w => w.status === 'running').length,
      queueDepth: this.messageQueue.filter(m => !m.acknowledged).length,
    };
  }

  private createFailedResult(task: Task, error: string): TaskResult {
    task.status = 'failed';
    task.error = error;
    return {
      taskId: task.id,
      taskName: task.name,
      agent: task.assignedTo,
      status: 'failed',
      output: undefined,
      durationMs: 0,
      error,
    };
  }

  private initMetrics(): OrchestratorMetrics {
    return {
      totalWorkflows: 0,
      completedWorkflows: 0,
      failedWorkflows: 0,
      totalTasks: 0,
      completedTasks: 0,
      failedTasks: 0,
      avgWorkflowDurationMs: 0,
      avgTaskDurationMs: 0,
      messagesSent: 0,
      circuitBreakerTrips: 0,
      tasksByAgent: {} as Record<AgentId, number>,
    };
  }
}

export default Orchestrator;
