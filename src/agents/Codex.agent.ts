/**
 * Glassbooth Codex Agent — Code Generation & Static Analysis Agent
 *
 * Handles code intelligence tasks within Glassbooth workflows:
 *  - Code generation from natural language prompts
 *  - Multi-provider LLM integration (OpenRouter, Ollama, OpenAI-compatible, local CLI)
 *  - Static code analysis: complexity, dependencies, security patterns, style, performance, types, dead code, duplication
 *  - Refactoring suggestions
 *  - Test generation and documentation generation
 */

import type { AgentId } from '../core/agent_identity.js';
import { buildScrubbedEnv } from '../tools/builtin_tools.js';

// ─── Types ────────────────────────────────────────────────────────────────────

export type LLMProvider =
  | { type: 'openrouter'; apiKey: string; model: string; baseUrl?: string }
  | { type: 'ollama'; model: string; baseUrl?: string }
  | { type: 'openai_compatible'; apiKey: string; model: string; baseUrl: string }
  | { type: 'local'; model: string; command: string; args?: string[] };

export type CodeLanguage =
  | 'typescript' | 'javascript' | 'python' | 'rust' | 'go'
  | 'html' | 'css' | 'json' | 'yaml' | 'markdown' | 'sql'
  | 'shell' | 'powershell' | 'dockerfile';

export interface CodexConfig {
  agentName?: AgentId;
  provider: LLMProvider;
  fallbackProviders: LLMProvider[];
  maxTokens: number;
  temperature: number;
  systemPrompt: string;
  contextWindowSize: number;
  enableStreaming: boolean;
  cacheResponses: boolean;
  cacheTtlMs: number;
}

export interface GenerateRequest {
  prompt: string;
  language: CodeLanguage;
  context?: string[];               // relevant code snippets for context
  constraints?: string[];           // rules the generated code must follow
  maxLength?: number;               // max lines
  style?: 'concise' | 'verbose' | 'documented';
  temperature?: number;
}

export interface GenerateResult {
  code: string;
  language: CodeLanguage;
  explanation: string;
  tokensUsed: number;
  model: string;
  provider: string;
  durationMs: number;
  cached: boolean;
  confidence: number;               // 0-1 model confidence estimate
}

export interface AnalysisRequest {
  code: string;
  language: CodeLanguage;
  checks: AnalysisCheck[];
}

export type AnalysisCheck =
  | 'complexity'        // cyclomatic complexity
  | 'dependencies'      // import/require analysis
  | 'security'          // common vulnerability patterns
  | 'style'             // code style issues
  | 'performance'       // performance anti-patterns
  | 'types'             // type safety issues
  | 'dead_code'         // unused exports/variables
  | 'duplication';      // code duplication detection

export interface AnalysisResult {
  checks: Record<AnalysisCheck, AnalysisFinding[]>;
  overallScore: number;             // 0-100
  summary: string;
  suggestions: RefactorSuggestion[];
}

export interface AnalysisFinding {
  severity: 'info' | 'warning' | 'error' | 'critical';
  message: string;
  line?: number;
  column?: number;
  rule: string;
  fix?: string;
}

export interface RefactorSuggestion {
  title: string;
  description: string;
  before: string;
  after: string;
  impact: 'low' | 'medium' | 'high';
  effort: 'trivial' | 'small' | 'medium' | 'large';
}

export interface TestGenRequest {
  code: string;
  language: CodeLanguage;
  framework: 'vitest' | 'jest' | 'mocha' | 'node_test';
  coverage: 'basic' | 'thorough' | 'exhaustive';
  includeEdgeCases: boolean;
  includeMocks: boolean;
}

export interface TestGenResult {
  testCode: string;
  testCount: number;
  coverageEstimate: number;         // 0-100 estimated coverage %
  framework: string;
  explanation: string;
}

export interface DocGenRequest {
  code: string;
  language: CodeLanguage;
  format: 'jsdoc' | 'readme' | 'api' | 'inline';
  audience: 'developer' | 'user' | 'api_consumer';
  includeExamples: boolean;
}

export interface DocGenResult {
  documentation: string;
  format: string;
  sections: string[];
  wordCount: number;
}

export interface ConversationMessage {
  role: 'system' | 'user' | 'assistant';
  content: string;
  timestamp: number;
}

export interface CodexMetrics {
  totalGenerations: number;
  totalAnalyses: number;
  totalTestGens: number;
  totalDocGens: number;
  avgGenerationMs: number;
  cacheHitRate: number;
  tokenUsage: { prompt: number; completion: number; total: number };
  providerUsage: Record<string, number>;
  errorCount: number;
  lastError: string | null;
}

// ─── Response Cache ───────────────────────────────────────────────────────────

interface CacheEntry<T> {
  result: T;
  expiresAt: number;
}

class CodexCache {
  private entries = new Map<string, CacheEntry<unknown>>();
  private maxEntries = 200;

  private hash(input: string): string {
    let hash = 0;
    for (let i = 0; i < input.length; i++) {
      const char = input.charCodeAt(i);
      hash = ((hash << 5) - hash) + char;
      hash |= 0;
    }
    return hash.toString(36);
  }

  get<T>(key: string): T | null {
    const entry = this.entries.get(key);
    if (!entry) return null;
    if (Date.now() > entry.expiresAt) {
      this.entries.delete(key);
      return null;
    }
    return entry.result as T;
  }

  set<T>(key: string, result: T, ttlMs: number): void {
    if (this.entries.size >= this.maxEntries) {
      const oldest = Array.from(this.entries.entries())
        .sort((a, b) => a[1].expiresAt - b[1].expiresAt)[0];
      if (oldest) this.entries.delete(oldest[0]);
    }
    this.entries.set(key, { result, expiresAt: Date.now() + ttlMs });
  }

  generateKey(type: string, input: unknown): string {
    return `${type}:${this.hash(JSON.stringify(input))}`;
  }

  clear(): void { this.entries.clear(); }
  get size(): number { return this.entries.size; }
}

// ─── Codex Agent ──────────────────────────────────────────────────────────────

export class CodexAgent {
  readonly name: AgentId;
  private config: CodexConfig;
  private cache: CodexCache;
  private conversation: ConversationMessage[] = [];
  private metrics: CodexMetrics;

  constructor(config: Partial<CodexConfig> & { provider: LLMProvider }) {
    this.name = config.agentName ?? 'engineer';
    this.config = {
      agentName: this.name,
      provider: config.provider,
      fallbackProviders: config.fallbackProviders ?? [],
      maxTokens: config.maxTokens ?? 4096,
      temperature: config.temperature ?? 0.3,
      systemPrompt: config.systemPrompt ?? this.defaultSystemPrompt(),
      contextWindowSize: config.contextWindowSize ?? 8192,
      enableStreaming: config.enableStreaming ?? false,
      cacheResponses: config.cacheResponses ?? true,
      cacheTtlMs: config.cacheTtlMs ?? 300_000,
    };
    this.cache = new CodexCache();
    this.metrics = this.initMetrics();
  }

  // ─── Code Generation ─────────────────────────────────────────────────

  async generate(request: GenerateRequest): Promise<GenerateResult> {
    const cacheKey = this.cache.generateKey('generate', request);
    if (this.config.cacheResponses) {
      const cached = this.cache.get<GenerateResult>(cacheKey);
      if (cached) {
        this.metrics.totalGenerations++;
        return { ...cached, cached: true };
      }
    }

    const start = Date.now();
    const messages = this.buildGenerateMessages(request);

    const providers = [this.config.provider, ...this.config.fallbackProviders];
    let lastError: Error | null = null;

    for (const provider of providers) {
      try {
        const response = await this.callLLM(provider, messages, request.temperature);
        const result: GenerateResult = {
          code: this.extractCode(response.content, request.language),
          language: request.language,
          explanation: this.extractExplanation(response.content),
          tokensUsed: response.tokensUsed,
          model: this.getModelName(provider),
          provider: provider.type,
          durationMs: Date.now() - start,
          cached: false,
          confidence: this.estimateConfidence(response.content),
        };

        this.metrics.totalGenerations++;
        this.metrics.avgGenerationMs =
          (this.metrics.avgGenerationMs * (this.metrics.totalGenerations - 1) + result.durationMs)
          / this.metrics.totalGenerations;
        this.metrics.tokenUsage.total += response.tokensUsed;
        this.metrics.providerUsage[provider.type] =
          (this.metrics.providerUsage[provider.type] ?? 0) + 1;

        if (this.config.cacheResponses) {
          this.cache.set(cacheKey, result, this.config.cacheTtlMs);
        }

        return result;
      } catch (err) {
        lastError = err instanceof Error ? err : new Error(String(err));
        this.metrics.errorCount++;
        this.metrics.lastError = lastError.message;
      }
    }

    throw lastError ?? new Error('All providers failed');
  }

  // ─── Code Analysis ────────────────────────────────────────────────────

  analyze(request: AnalysisRequest): AnalysisResult {
    const findings: Record<AnalysisCheck, AnalysisFinding[]> = {
      complexity: [],
      dependencies: [],
      security: [],
      style: [],
      performance: [],
      types: [],
      dead_code: [],
      duplication: [],
    };

    const lines = request.code.split('\n');

    for (const check of request.checks) {
      switch (check) {
        case 'complexity':
          findings.complexity = this.analyzeComplexity(request.code, lines);
          break;
        case 'dependencies':
          findings.dependencies = this.analyzeDependencies(request.code, request.language);
          break;
        case 'security':
          findings.security = this.analyzeSecurity(request.code, request.language);
          break;
        case 'style':
          findings.style = this.analyzeStyle(request.code, lines);
          break;
        case 'performance':
          findings.performance = this.analyzePerformance(request.code, request.language);
          break;
        case 'types':
          findings.types = this.analyzeTypes(request.code, request.language);
          break;
        case 'dead_code':
          findings.dead_code = this.analyzeDeadCode(request.code);
          break;
        case 'duplication':
          findings.duplication = this.analyzeDuplication(request.code, lines);
          break;
      }
    }

    const allFindings = Object.values(findings).flat();
    const criticals = allFindings.filter(f => f.severity === 'critical').length;
    const errors = allFindings.filter(f => f.severity === 'error').length;
    const warnings = allFindings.filter(f => f.severity === 'warning').length;

    const overallScore = Math.max(0, 100 - criticals * 20 - errors * 10 - warnings * 3);

    this.metrics.totalAnalyses++;

    return {
      checks: findings,
      overallScore,
      summary: `Score: ${overallScore}/100 — ${criticals} critical, ${errors} errors, ${warnings} warnings across ${allFindings.length} findings`,
      suggestions: this.generateRefactorSuggestions(findings),
    };
  }

  // ─── Test Generation ──────────────────────────────────────────────────

  async generateTests(request: TestGenRequest): Promise<TestGenResult> {
    const prompt = this.buildTestGenPrompt(request);
    const messages: ConversationMessage[] = [
      { role: 'system', content: `You are a test engineer. Generate ${request.framework} tests for the following code. Coverage level: ${request.coverage}. ${request.includeEdgeCases ? 'Include edge cases.' : ''} ${request.includeMocks ? 'Include mocks/stubs.' : ''} Output only valid test code.`, timestamp: Date.now() },
      { role: 'user', content: prompt, timestamp: Date.now() },
    ];

    const response = await this.callLLM(this.config.provider, messages);
    const testCode = this.extractCode(response.content, request.language);
    const testCount = (testCode.match(/\b(it|test|describe)\s*\(/g) ?? []).length;

    this.metrics.totalTestGens++;

    return {
      testCode,
      testCount,
      coverageEstimate: request.coverage === 'exhaustive' ? 90 : request.coverage === 'thorough' ? 75 : 50,
      framework: request.framework,
      explanation: `Generated ${testCount} tests using ${request.framework} with ${request.coverage} coverage targeting.`,
    };
  }

  // ─── Documentation Generation ─────────────────────────────────────────

  async generateDocs(request: DocGenRequest): Promise<DocGenResult> {
    const prompt = this.buildDocGenPrompt(request);
    const messages: ConversationMessage[] = [
      { role: 'system', content: `You are a technical writer. Generate ${request.format} documentation for the given code. Audience: ${request.audience}. ${request.includeExamples ? 'Include usage examples.' : ''} Be thorough and accurate.`, timestamp: Date.now() },
      { role: 'user', content: prompt, timestamp: Date.now() },
    ];

    const response = await this.callLLM(this.config.provider, messages);

    this.metrics.totalDocGens++;

    const sections = response.content.split(/(?=^#{1,3}\s)/m).filter(Boolean).map(s => s.trim().split('\n')[0]);

    return {
      documentation: response.content,
      format: request.format,
      sections,
      wordCount: response.content.split(/\s+/).length,
    };
  }

  // ─── Conversation Management ──────────────────────────────────────────

  addContext(message: string, role: 'user' | 'assistant' = 'user'): void {
    this.conversation.push({ role, content: message, timestamp: Date.now() });
    // Trim conversation to fit context window
    while (this.conversationTokenEstimate() > this.config.contextWindowSize) {
      // Remove oldest non-system messages
      const idx = this.conversation.findIndex(m => m.role !== 'system');
      if (idx >= 0) this.conversation.splice(idx, 1);
      else break;
    }
  }

  clearConversation(): void {
    this.conversation = [];
  }

  // ─── Metrics ──────────────────────────────────────────────────────────

  getMetrics(): CodexMetrics {
    const totalCacheable = this.metrics.totalGenerations;
    this.metrics.cacheHitRate = totalCacheable > 0
      ? (this.cache.size / Math.max(totalCacheable, 1))
      : 0;
    return { ...this.metrics };
  }

  resetMetrics(): void { this.metrics = this.initMetrics(); }

  // ─── LLM Provider Interface ───────────────────────────────────────────

  private async callLLM(
    provider: LLMProvider,
    messages: ConversationMessage[],
    temperature?: number
  ): Promise<{ content: string; tokensUsed: number }> {
    const temp = temperature ?? this.config.temperature;

    switch (provider.type) {
      case 'openrouter': {
        const response = await fetch(provider.baseUrl ?? 'https://openrouter.ai/api/v1/chat/completions', {
          method: 'POST',
          headers: {
            'Authorization': `Bearer ${provider.apiKey}`,
            'Content-Type': 'application/json',
            'HTTP-Referer': 'https://github.com/Caveman410/glassbooth',
            'X-Title': 'Glassbooth Codex Agent',
          },
          body: JSON.stringify({
            model: provider.model,
            messages: messages.map(m => ({ role: m.role, content: m.content })),
            max_tokens: this.config.maxTokens,
            temperature: temp,
          }),
        });
        if (!response.ok) throw new Error(`OpenRouter error: ${response.status} ${await response.text()}`);
        const data = await response.json() as { choices: Array<{ message: { content: string } }>; usage: { total_tokens: number } };
        return { content: data.choices[0].message.content, tokensUsed: data.usage?.total_tokens ?? 0 };
      }

      case 'ollama': {
        const response = await fetch(`${provider.baseUrl ?? 'http://localhost:11434'}/api/chat`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            model: provider.model,
            messages: messages.map(m => ({ role: m.role, content: m.content })),
            options: { temperature: temp, num_predict: this.config.maxTokens },
            stream: false,
          }),
        });
        if (!response.ok) throw new Error(`Ollama error: ${response.status}`);
        const data = await response.json() as { message: { content: string }; eval_count?: number; prompt_eval_count?: number };
        return {
          content: data.message.content,
          tokensUsed: (data.eval_count ?? 0) + (data.prompt_eval_count ?? 0),
        };
      }

      case 'openai_compatible': {
        const response = await fetch(`${provider.baseUrl}/chat/completions`, {
          method: 'POST',
          headers: {
            'Authorization': `Bearer ${provider.apiKey}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            model: provider.model,
            messages: messages.map(m => ({ role: m.role, content: m.content })),
            max_tokens: this.config.maxTokens,
            temperature: temp,
          }),
        });
        if (!response.ok) throw new Error(`API error: ${response.status}`);
        const data = await response.json() as { choices: Array<{ message: { content: string } }>; usage: { total_tokens: number } };
        return { content: data.choices[0].message.content, tokensUsed: data.usage?.total_tokens ?? 0 };
      }

      case 'local': {
        const { execFileSync } = await import('node:child_process');
        const promptInput = messages.map(m => m.content).join('\n');
        const stdout = execFileSync(provider.command, provider.args ?? [], {
          input: promptInput,
          encoding: 'utf8',
          timeout: 60_000,
          maxBuffer: 10 * 1024 * 1024,
          env: buildScrubbedEnv(),
        });
        return { content: stdout, tokensUsed: 0 };
      }

      default:
        throw new Error(`Unknown provider type`);
    }
  }

  // ─── Analysis Helpers ─────────────────────────────────────────────────

  private analyzeComplexity(code: string, lines: string[]): AnalysisFinding[] {
    const findings: AnalysisFinding[] = [];
    const controlFlow = /\b(if|else|for|while|do|switch|case|catch|&&|\|\||\?)/g;
    let functionStart = -1;
    let braceDepth = 0;
    let complexity = 1;

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (/\b(function|=>|class\s)/.test(line) && braceDepth === 0) {
        functionStart = i;
        complexity = 1;
      }
      const matches = line.match(controlFlow);
      if (matches) complexity += matches.length;
      braceDepth += (line.match(/{/g) ?? []).length - (line.match(/}/g) ?? []).length;

      if (braceDepth === 0 && functionStart >= 0) {
        if (complexity > 10) {
          findings.push({
            severity: complexity > 20 ? 'error' : 'warning',
            message: `High cyclomatic complexity: ${complexity}`,
            line: functionStart + 1,
            rule: 'complexity-threshold',
            fix: 'Extract complex logic into smaller functions',
          });
        }
        functionStart = -1;
        complexity = 1;
      }
    }

    // Overall file complexity
    const totalBranches = (code.match(controlFlow) ?? []).length;
    if (totalBranches > 50) {
      findings.push({
        severity: 'warning',
        message: `File has ${totalBranches} branching statements — consider splitting`,
        rule: 'file-complexity',
      });
    }

    return findings;
  }

  private analyzeDependencies(code: string, language: CodeLanguage): AnalysisFinding[] {
    const findings: AnalysisFinding[] = [];

    if (language === 'typescript' || language === 'javascript') {
      const imports = code.match(/(?:import\s+.*?from\s+['"]([^'"]+)['"]|require\s*\(\s*['"]([^'"]+)['"]\s*\))/g) ?? [];
      const deps = new Set<string>();

      for (const imp of imports) {
        const match = imp.match(/['"]([^'"]+)['"]/);
        if (match) deps.add(match[1]);
      }

      // Check for duplicate imports
      const importLines = code.split('\n').filter(l => /^\s*(import|const.*require)/.test(l));
      const importSources = new Map<string, number[]>();
      importLines.forEach((line, idx) => {
        const m = line.match(/['"]([^'"]+)['"]/);
        if (m) {
          const existing = importSources.get(m[1]) ?? [];
          existing.push(idx + 1);
          importSources.set(m[1], existing);
        }
      });

      for (const [source, lineNums] of importSources) {
        if (lineNums.length > 1) {
          findings.push({
            severity: 'warning',
            message: `Duplicate import from "${source}" on lines ${lineNums.join(', ')}`,
            line: lineNums[1],
            rule: 'no-duplicate-imports',
            fix: `Consolidate imports from "${source}" into a single statement`,
          });
        }
      }

      // Check for Node.js built-in usage
      const nodeBuiltins = ['fs', 'path', 'crypto', 'http', 'https', 'os', 'child_process', 'util'];
      for (const dep of deps) {
        if (nodeBuiltins.includes(dep) || dep.startsWith('node:')) {
          findings.push({
            severity: 'info',
            message: `Uses Node.js built-in: ${dep}`,
            rule: 'node-builtin-usage',
          });
        }
      }
    }

    return findings;
  }

  private analyzeSecurity(code: string, _language: CodeLanguage): AnalysisFinding[] {
    const findings: AnalysisFinding[] = [];

    // Hardcoded secrets
    const secretPatterns = [
      { pattern: /(?:password|secret|api_?key|token)\s*[:=]\s*['"][^'"]{8,}['"]/gi, rule: 'no-hardcoded-secrets' },
      { pattern: /(?:-----BEGIN (?:RSA |EC )?PRIVATE KEY-----)/g, rule: 'no-private-keys' },
      { pattern: /(?:ghp_|github_pat_|sk-|pk_live_|rk_live_)\w+/g, rule: 'no-api-tokens' },
    ];

    const lines = code.split('\n');
    for (const { pattern, rule } of secretPatterns) {
      for (let i = 0; i < lines.length; i++) {
        if (pattern.test(lines[i])) {
          findings.push({
            severity: 'critical',
            message: `Potential hardcoded secret detected`,
            line: i + 1,
            rule,
            fix: 'Use environment variables or a secrets manager',
          });
        }
        pattern.lastIndex = 0;
      }
    }

    // SQL injection
    if (/\$\{.*\}.*(?:SELECT|INSERT|UPDATE|DELETE|DROP)/i.test(code) ||
        /['"].*\+.*(?:SELECT|INSERT|UPDATE|DELETE|DROP)/i.test(code)) {
      findings.push({
        severity: 'critical',
        message: 'Potential SQL injection — use parameterized queries',
        rule: 'no-sql-injection',
        fix: 'Use parameterized queries instead of string concatenation',
      });
    }

    // eval usage
    if (/\beval\s*\(/.test(code)) {
      findings.push({
        severity: 'error',
        message: 'Use of eval() — potential code injection vector',
        rule: 'no-eval',
        fix: 'Replace eval with safer alternatives (Function constructor, JSON.parse, etc.)',
      });
    }

    // innerHTML
    if (/\.innerHTML\s*=/.test(code)) {
      findings.push({
        severity: 'warning',
        message: 'Direct innerHTML assignment — potential XSS vulnerability',
        rule: 'no-innerHTML',
        fix: 'Use textContent, DOM APIs, or a sanitization library',
      });
    }

    return findings;
  }

  private analyzeStyle(_code: string, lines: string[]): AnalysisFinding[] {
    const findings: AnalysisFinding[] = [];

    for (let i = 0; i < lines.length; i++) {
      // Long lines
      if (lines[i].length > 120) {
        findings.push({
          severity: 'info',
          message: `Line exceeds 120 characters (${lines[i].length})`,
          line: i + 1,
          rule: 'max-line-length',
        });
      }

      // Console.log statements
      if (/\bconsole\.(log|debug|info)\b/.test(lines[i]) && !/\/\//.test(lines[i].split('console')[0])) {
        findings.push({
          severity: 'warning',
          message: 'console.log statement — use a proper logger in production',
          line: i + 1,
          rule: 'no-console',
          fix: 'Replace with structured logger (e.g., pino, winston)',
        });
      }

      // TODO/FIXME/HACK comments
      if (/\/\/\s*(TODO|FIXME|HACK|XXX|TEMP)\b/i.test(lines[i])) {
        findings.push({
          severity: 'info',
          message: `Unresolved TODO/FIXME comment`,
          line: i + 1,
          rule: 'no-unresolved-todos',
        });
      }
    }

    // File length
    if (lines.length > 500) {
      findings.push({
        severity: 'warning',
        message: `File has ${lines.length} lines — consider splitting into smaller modules`,
        rule: 'max-file-length',
      });
    }

    return findings;
  }

  private analyzePerformance(code: string, _language: CodeLanguage): AnalysisFinding[] {
    const findings: AnalysisFinding[] = [];

    // Nested loops
    const nestedLoopPattern = /\b(for|while)\s*\([\s\S]*?\{[\s\S]*?\b(for|while)\s*\(/g;
    if (nestedLoopPattern.test(code)) {
      findings.push({
        severity: 'warning',
        message: 'Nested loops detected — O(n²) or worse complexity',
        rule: 'no-nested-loops',
        fix: 'Consider using a Map/Set for O(n) lookup or restructuring the algorithm',
      });
    }

    // Synchronous file operations
    if (/\b(readFileSync|writeFileSync|appendFileSync|mkdirSync|existsSync)\b/.test(code)) {
      findings.push({
        severity: 'warning',
        message: 'Synchronous file system operations block the event loop',
        rule: 'prefer-async-fs',
        fix: 'Use async/await with fs/promises',
      });
    }

    // Array methods in hot paths
    const chainedArray = /\.\w+\(.*?\)\.\w+\(.*?\)\.\w+\(/g;
    if (chainedArray.test(code)) {
      findings.push({
        severity: 'info',
        message: 'Chained array methods create intermediate arrays — consider a single reduce or for-loop',
        rule: 'optimize-array-chains',
      });
    }

    return findings;
  }

  private analyzeTypes(code: string, language: CodeLanguage): AnalysisFinding[] {
    const findings: AnalysisFinding[] = [];

    if (language !== 'typescript') return findings;

    // `any` usage
    const anyCount = (code.match(/:\s*any\b/g) ?? []).length;
    if (anyCount > 0) {
      findings.push({
        severity: 'warning',
        message: `${anyCount} uses of 'any' type — weakens type safety`,
        rule: 'no-explicit-any',
        fix: 'Replace with specific types, generics, or unknown',
      });
    }

    // Non-null assertions
    const bangCount = (code.match(/!\./g) ?? []).length;
    if (bangCount > 3) {
      findings.push({
        severity: 'warning',
        message: `${bangCount} non-null assertions (!) — consider proper null checks`,
        rule: 'no-non-null-assertion',
        fix: 'Use optional chaining (?.) or explicit null guards',
      });
    }

    // @ts-ignore / @ts-expect-error
    const ignoreCount = (code.match(/@ts-(ignore|expect-error)/g) ?? []).length;
    if (ignoreCount > 0) {
      findings.push({
        severity: 'warning',
        message: `${ignoreCount} TypeScript suppression comments`,
        rule: 'no-ts-ignore',
        fix: 'Fix the underlying type error instead of suppressing it',
      });
    }

    return findings;
  }

  private analyzeDeadCode(code: string): AnalysisFinding[] {
    const findings: AnalysisFinding[] = [];

    // Exports that are never imported (within same file — limited scope)
    const exports = code.match(/export\s+(?:function|const|class|interface|type|enum)\s+(\w+)/g) ?? [];
    const exportNames = exports.map(e => e.split(/\s+/).pop()!);

    // Unused variables (basic detection)
    const declarations = code.match(/(?:const|let|var)\s+(\w+)\s*=/g) ?? [];
    for (const decl of declarations) {
      const varName = decl.match(/(?:const|let|var)\s+(\w+)/)?.[1];
      if (!varName) continue;

      // Count occurrences (excluding the declaration itself)
      const regex = new RegExp(`\\b${varName}\\b`, 'g');
      const occurrences = (code.match(regex) ?? []).length;
      if (occurrences <= 1 && !exportNames.includes(varName)) {
        findings.push({
          severity: 'info',
          message: `Variable "${varName}" appears to be unused`,
          rule: 'no-unused-vars',
          fix: `Remove unused variable "${varName}" or use it`,
        });
      }
    }

    return findings;
  }

  private analyzeDuplication(_code: string, lines: string[]): AnalysisFinding[] {
    const findings: AnalysisFinding[] = [];

    // Sliding window for duplicate blocks (5+ consecutive lines)
    const windowSize = 5;
    const blocks = new Map<string, number[]>();

    for (let i = 0; i <= lines.length - windowSize; i++) {
      const block = lines.slice(i, i + windowSize)
        .map(l => l.trim())
        .filter(l => l.length > 0 && !l.startsWith('//') && !l.startsWith('*'))
        .join('|');

      if (block.length < 20) continue; // Skip trivial blocks

      const existing = blocks.get(block);
      if (existing) {
        existing.push(i + 1);
      } else {
        blocks.set(block, [i + 1]);
      }
    }

    for (const [, lineNums] of blocks) {
      if (lineNums.length > 1) {
        findings.push({
          severity: 'warning',
          message: `Duplicate code block found at lines: ${lineNums.join(', ')}`,
          rule: 'no-code-duplication',
          fix: 'Extract duplicated code into a shared function',
        });
      }
    }

    return findings;
  }

  private generateRefactorSuggestions(findings: Record<AnalysisCheck, AnalysisFinding[]>): RefactorSuggestion[] {
    const suggestions: RefactorSuggestion[] = [];

    if (findings.complexity.some(f => f.severity === 'error')) {
      suggestions.push({
        title: 'Extract Complex Logic',
        description: 'Break down functions with high cyclomatic complexity into smaller, focused helper functions',
        before: 'function process(data) { if (a) { if (b) { ... } } else { for (...) { if (c) { ... } } } }',
        after: 'function process(data) {\n  return isValid(data) ? handleValid(data) : handleInvalid(data);\n}',
        impact: 'high',
        effort: 'medium',
      });
    }

    if (findings.security.some(f => f.severity === 'critical')) {
      suggestions.push({
        title: 'Externalize Secrets',
        description: 'Move all hardcoded secrets to environment variables or a dedicated secrets manager',
        before: 'const API_KEY = "sk-abc123..."',
        after: 'const API_KEY = process.env.API_KEY ?? throwMissing("API_KEY")',
        impact: 'high',
        effort: 'small',
      });
    }

    if (findings.duplication.length > 0) {
      suggestions.push({
        title: 'DRY: Extract Shared Logic',
        description: 'Create shared utility functions for duplicated code blocks',
        before: '// Same 5+ lines repeated in multiple places',
        after: '// Single function called from multiple places',
        impact: 'medium',
        effort: 'small',
      });
    }

    return suggestions;
  }

  // ─── Prompt Builders ──────────────────────────────────────────────────

  private buildGenerateMessages(request: GenerateRequest): ConversationMessage[] {
    const messages: ConversationMessage[] = [
      { role: 'system', content: this.config.systemPrompt, timestamp: Date.now() },
    ];

    if (request.context?.length) {
      messages.push({
        role: 'user',
        content: `Context code:\n\`\`\`${request.language}\n${request.context.join('\n\n')}\n\`\`\``,
        timestamp: Date.now(),
      });
    }

    let userPrompt = request.prompt;
    if (request.constraints?.length) {
      userPrompt += `\n\nConstraints:\n${request.constraints.map(c => `- ${c}`).join('\n')}`;
    }
    if (request.style) {
      userPrompt += `\n\nStyle: ${request.style}`;
    }
    userPrompt += `\n\nLanguage: ${request.language}`;

    messages.push({ role: 'user', content: userPrompt, timestamp: Date.now() });
    return messages;
  }

  private buildTestGenPrompt(request: TestGenRequest): string {
    return `Generate ${request.framework} tests for the following ${request.language} code:\n\n\`\`\`${request.language}\n${request.code}\n\`\`\`\n\nCoverage level: ${request.coverage}\n${request.includeEdgeCases ? 'Include edge cases (null, empty, boundary values).\n' : ''}${request.includeMocks ? 'Include mocks and stubs for external dependencies.\n' : ''}`;
  }

  private buildDocGenPrompt(request: DocGenRequest): string {
    return `Generate ${request.format} documentation for the following ${request.language} code:\n\n\`\`\`${request.language}\n${request.code}\n\`\`\`\n\nAudience: ${request.audience}\n${request.includeExamples ? 'Include practical usage examples.\n' : ''}`;
  }

  // ─── Utility ──────────────────────────────────────────────────────────

  private extractCode(content: string, language: CodeLanguage): string {
    const codeBlockRegex = new RegExp(`\`\`\`(?:${language})?\\n([\\s\\S]*?)\`\`\``, 'g');
    const matches = content.match(codeBlockRegex);
    if (matches) {
      return matches.map(m => m.replace(/```\w*\n?/g, '').trim()).join('\n\n');
    }
    return content;
  }

  private extractExplanation(content: string): string {
    return content.replace(/```[\s\S]*?```/g, '').trim().slice(0, 500);
  }

  private estimateConfidence(content: string): number {
    const hasCode = /```/.test(content);
    const hasExplanation = content.replace(/```[\s\S]*?```/g, '').trim().length > 20;
    const length = content.length;

    let confidence = 0.5;
    if (hasCode) confidence += 0.2;
    if (hasExplanation) confidence += 0.1;
    if (length > 100) confidence += 0.1;
    if (length > 500) confidence += 0.1;
    return Math.min(confidence, 1.0);
  }

  private conversationTokenEstimate(): number {
    return this.conversation.reduce((sum, m) => sum + Math.ceil(m.content.length / 4), 0);
  }

  private getModelName(provider: LLMProvider): string {
    return provider.model;
  }

  private defaultSystemPrompt(): string {
    return `You are the Glassbooth Codex Agent — a code generation and static analysis assistant specializing in TypeScript, Node.js, and modern full-stack engineering.

Rules:
- Generate clean, type-safe, production-quality code
- Include explicit error handling and input validation
- Prefer composition over inheritance
- Use descriptive variable and function names
- Add JSDoc comments for public APIs
- Never include hardcoded secrets or credentials
- Prefer async/await over callbacks or raw promises`;
  }

  private initMetrics(): CodexMetrics {
    return {
      totalGenerations: 0,
      totalAnalyses: 0,
      totalTestGens: 0,
      totalDocGens: 0,
      avgGenerationMs: 0,
      cacheHitRate: 0,
      tokenUsage: { prompt: 0, completion: 0, total: 0 },
      providerUsage: {},
      errorCount: 0,
      lastError: null,
    };
  }
}

export default CodexAgent;
