/**
 * Glassbooth REST Agent — Production HTTP/API Client Agent
 *
 * Handles HTTP/API interactions for the Glassbooth platform:
 *  - Dynamic API client with auth strategies (Bearer, API Key, OAuth2, Basic)
 *  - Request/response interceptor pipeline
 *  - Automatic retry with exponential backoff
 *  - Response caching with configurable TTL
 *  - Rate limit awareness and throttling
 *  - Request batching for bulk operations
 *  - Request logging and latency metrics
 */

import type { AgentId } from '../core/agent_identity.js';

// ─── Types ────────────────────────────────────────────────────────────────────

export type AuthStrategy =
  | { type: 'bearer'; token: string }
  | { type: 'api_key'; header: string; key: string }
  | { type: 'basic'; username: string; password: string }
  | { type: 'oauth2'; clientId: string; clientSecret: string; tokenUrl: string; scopes: string[] }
  | { type: 'none' };

export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE' | 'HEAD' | 'OPTIONS';

export interface RestConfig {
  agentName?: AgentId;
  baseUrl: string;
  auth: AuthStrategy;
  defaultHeaders: Record<string, string>;
  timeout: number;
  retryConfig: RetryConfig;
  cacheConfig: CacheConfig;
  rateLimitConfig: RateLimitConfig;
}

export interface RetryConfig {
  maxRetries: number;
  baseDelayMs: number;
  maxDelayMs: number;
  retryableStatuses: number[];
  retryableErrors: string[];
}

export interface CacheConfig {
  enabled: boolean;
  defaultTtlMs: number;
  maxEntries: number;
  cacheableMethods: HttpMethod[];
}

export interface RateLimitConfig {
  maxRequestsPerSecond: number;
  maxRequestsPerMinute: number;
  respectRetryAfter: boolean;
}

export interface RestRequest {
  method: HttpMethod;
  path: string;
  headers?: Record<string, string>;
  query?: Record<string, string | number | boolean>;
  body?: unknown;
  timeout?: number;
  skipCache?: boolean;
  skipAuth?: boolean;
  tags?: string[];
}

export interface RestResponse<T = unknown> {
  status: number;
  statusText: string;
  headers: Record<string, string>;
  data: T;
  durationMs: number;
  cached: boolean;
  retryCount: number;
  requestId: string;
}

export interface Interceptor {
  name: string;
  priority: number;
  onRequest?: (request: RestRequest) => RestRequest | Promise<RestRequest>;
  onResponse?: (response: RestResponse) => RestResponse | Promise<RestResponse>;
  onError?: (error: Error, request: RestRequest) => void;
}

export interface RequestMetrics {
  totalRequests: number;
  successCount: number;
  failureCount: number;
  cacheHits: number;
  avgLatencyMs: number;
  p95LatencyMs: number;
  rateLimitHits: number;
  byEndpoint: Map<string, { count: number; avgMs: number; errors: number }>;
}

export interface BatchRequest {
  id: string;
  request: RestRequest;
}

export interface BatchResponse {
  id: string;
  response?: RestResponse;
  error?: string;
}

// ─── Cache ────────────────────────────────────────────────────────────────────

interface CacheEntry {
  response: RestResponse;
  expiresAt: number;
  key: string;
}

class ResponseCache {
  private entries = new Map<string, CacheEntry>();
  private config: CacheConfig;

  constructor(config: CacheConfig) {
    this.config = config;
  }

  generateKey(request: RestRequest): string {
    const queryStr = request.query ? JSON.stringify(request.query) : '';
    return `${request.method}:${request.path}:${queryStr}`;
  }

  get(request: RestRequest): RestResponse | null {
    if (!this.config.enabled) return null;
    if (!this.config.cacheableMethods.includes(request.method)) return null;
    if (request.skipCache) return null;

    const key = this.generateKey(request);
    const entry = this.entries.get(key);

    if (!entry) return null;
    if (Date.now() > entry.expiresAt) {
      this.entries.delete(key);
      return null;
    }

    return { ...entry.response, cached: true };
  }

  set(request: RestRequest, response: RestResponse, ttlMs?: number): void {
    if (!this.config.enabled) return;
    if (!this.config.cacheableMethods.includes(request.method)) return;

    // Evict if at capacity
    if (this.entries.size >= this.config.maxEntries) {
      const oldest = Array.from(this.entries.entries())
        .sort((a, b) => a[1].expiresAt - b[1].expiresAt)[0];
      if (oldest) this.entries.delete(oldest[0]);
    }

    const key = this.generateKey(request);
    this.entries.set(key, {
      response: { ...response },
      expiresAt: Date.now() + (ttlMs ?? this.config.defaultTtlMs),
      key,
    });
  }

  invalidate(pattern?: string): number {
    if (!pattern) {
      const count = this.entries.size;
      this.entries.clear();
      return count;
    }
    let count = 0;
    for (const [key] of this.entries) {
      if (key.includes(pattern)) {
        this.entries.delete(key);
        count++;
      }
    }
    return count;
  }

  get size(): number { return this.entries.size; }
}

// ─── Rate Limiter ─────────────────────────────────────────────────────────────

class RateLimiter {
  private timestamps: number[] = [];
  private config: RateLimitConfig;
  private retryAfterUntil: number = 0;

  constructor(config: RateLimitConfig) {
    this.config = config;
  }

  async acquire(): Promise<void> {
    // Respect Retry-After header
    if (Date.now() < this.retryAfterUntil) {
      const waitMs = this.retryAfterUntil - Date.now();
      await new Promise(resolve => setTimeout(resolve, waitMs));
    }

    const now = Date.now();
    this.timestamps = this.timestamps.filter(t => t > now - 60_000);

    // Per-second check
    const lastSecond = this.timestamps.filter(t => t > now - 1_000);
    if (lastSecond.length >= this.config.maxRequestsPerSecond) {
      const waitMs = 1_000 - (now - lastSecond[0]);
      await new Promise(resolve => setTimeout(resolve, Math.max(0, waitMs)));
    }

    // Per-minute check
    if (this.timestamps.length >= this.config.maxRequestsPerMinute) {
      const waitMs = 60_000 - (now - this.timestamps[0]);
      await new Promise(resolve => setTimeout(resolve, Math.max(0, waitMs)));
    }

    this.timestamps.push(Date.now());
  }

  setRetryAfter(seconds: number): void {
    this.retryAfterUntil = Date.now() + seconds * 1000;
  }
}

// ─── REST Agent ───────────────────────────────────────────────────────────────

export class RESTAgent {
  readonly name: AgentId;
  private config: RestConfig;
  private cache: ResponseCache;
  private rateLimiter: RateLimiter;
  private interceptors: Interceptor[] = [];
  private metrics: RequestMetrics;
  private latencies: number[] = [];
  private oauthToken: string | null = null;
  private oauthExpiresAt: number = 0;

  constructor(config: Partial<RestConfig> & { baseUrl: string }) {
    this.name = config.agentName ?? 'backend';
    this.config = {
      agentName: this.name,
      baseUrl: config.baseUrl.replace(/\/$/, ''),
      auth: config.auth ?? { type: 'none' },
      defaultHeaders: {
        'Content-Type': 'application/json',
        'Accept': 'application/json',
        'User-Agent': 'Glassbooth-REST-Agent/2.0',
        ...config.defaultHeaders,
      },
      timeout: config.timeout ?? 30_000,
      retryConfig: config.retryConfig ?? {
        maxRetries: 3,
        baseDelayMs: 200,
        maxDelayMs: 10_000,
        retryableStatuses: [408, 429, 500, 502, 503, 504],
        retryableErrors: ['ECONNRESET', 'ETIMEDOUT', 'ENOTFOUND', 'fetch failed'],
      },
      cacheConfig: config.cacheConfig ?? {
        enabled: true,
        defaultTtlMs: 60_000,
        maxEntries: 500,
        cacheableMethods: ['GET', 'HEAD', 'OPTIONS'],
      },
      rateLimitConfig: config.rateLimitConfig ?? {
        maxRequestsPerSecond: 10,
        maxRequestsPerMinute: 300,
        respectRetryAfter: true,
      },
    };

    this.cache = new ResponseCache(this.config.cacheConfig);
    this.rateLimiter = new RateLimiter(this.config.rateLimitConfig);
    this.metrics = this.initMetrics();
  }

  // ─── Interceptors ─────────────────────────────────────────────────────

  addInterceptor(interceptor: Interceptor): void {
    this.interceptors.push(interceptor);
    this.interceptors.sort((a, b) => a.priority - b.priority);
  }

  removeInterceptor(name: string): boolean {
    const idx = this.interceptors.findIndex(i => i.name === name);
    if (idx >= 0) { this.interceptors.splice(idx, 1); return true; }
    return false;
  }

  // ─── Auth ─────────────────────────────────────────────────────────────

  private async getAuthHeaders(): Promise<Record<string, string>> {
    const auth = this.config.auth;
    switch (auth.type) {
      case 'bearer':
        return { Authorization: `Bearer ${auth.token}` };
      case 'api_key':
        return { [auth.header]: auth.key };
      case 'basic': {
        const encoded = Buffer.from(`${auth.username}:${auth.password}`).toString('base64');
        return { Authorization: `Basic ${encoded}` };
      }
      case 'oauth2':
        return { Authorization: `Bearer ${await this.getOAuthToken(auth)}` };
      case 'none':
      default:
        return {};
    }
  }

  private async getOAuthToken(auth: Extract<AuthStrategy, { type: 'oauth2' }>): Promise<string> {
    if (this.oauthToken && Date.now() < this.oauthExpiresAt - 30_000) {
      return this.oauthToken;
    }

    const response = await fetch(auth.tokenUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'client_credentials',
        client_id: auth.clientId,
        client_secret: auth.clientSecret,
        scope: auth.scopes.join(' '),
      }),
    });

    if (!response.ok) throw new Error(`OAuth2 token fetch failed: ${response.status}`);
    const data = await response.json() as { access_token: string; expires_in: number };
    this.oauthToken = data.access_token;
    this.oauthExpiresAt = Date.now() + data.expires_in * 1000;
    return this.oauthToken;
  }

  // ─── Core Request ─────────────────────────────────────────────────────

  async request<T = unknown>(req: RestRequest): Promise<RestResponse<T>> {
    const requestId = `req-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;

    // Check cache
    const cached = this.cache.get(req);
    if (cached) {
      this.metrics.cacheHits++;
      return cached as RestResponse<T>;
    }

    // Run request interceptors
    let processedReq = { ...req };
    for (const interceptor of this.interceptors) {
      if (interceptor.onRequest) {
        processedReq = await interceptor.onRequest(processedReq);
      }
    }

    // Rate limiting
    await this.rateLimiter.acquire();

    // Build URL
    const url = new URL(processedReq.path, this.config.baseUrl);
    if (processedReq.query) {
      for (const [key, value] of Object.entries(processedReq.query)) {
        url.searchParams.set(key, String(value));
      }
    }

    // Build headers
    const authHeaders = processedReq.skipAuth ? {} : await this.getAuthHeaders();
    const headers = {
      ...this.config.defaultHeaders,
      ...authHeaders,
      ...processedReq.headers,
      'X-Request-ID': requestId,
    };

    // Execute with retry
    let lastError: Error | null = null;
    let retryCount = 0;

    for (let attempt = 0; attempt <= this.config.retryConfig.maxRetries; attempt++) {
      const start = Date.now();

      try {
        const controller = new AbortController();
        const timeoutMs = processedReq.timeout ?? this.config.timeout;
        const timeoutId = setTimeout(() => controller.abort(), timeoutMs);

        let fetchResponse: Response;
        try {
          fetchResponse = await fetch(url.toString(), {
            method: processedReq.method,
            headers,
            body: processedReq.body ? JSON.stringify(processedReq.body) : undefined,
            signal: controller.signal,
          });
        } finally {
          clearTimeout(timeoutId);
        }

        const durationMs = Date.now() - start;

        // Handle rate limit response
        if (fetchResponse.status === 429 && this.config.rateLimitConfig.respectRetryAfter) {
          const retryAfter = fetchResponse.headers.get('retry-after');
          if (retryAfter) {
            this.rateLimiter.setRetryAfter(parseInt(retryAfter, 10) || 60);
          }
          this.metrics.rateLimitHits++;
        }

        // Parse response
        const responseHeaders: Record<string, string> = {};
        fetchResponse.headers.forEach((v, k) => { responseHeaders[k] = v; });

        let data: unknown;
        const contentType = fetchResponse.headers.get('content-type') ?? '';
        if (contentType.includes('application/json')) {
          data = await fetchResponse.json();
        } else {
          data = await fetchResponse.text();
        }

        let response: RestResponse<T> = {
          status: fetchResponse.status,
          statusText: fetchResponse.statusText,
          headers: responseHeaders,
          data: data as T,
          durationMs,
          cached: false,
          retryCount,
          requestId,
        };

        // Run response interceptors
        for (const interceptor of this.interceptors) {
          if (interceptor.onResponse) {
            response = await interceptor.onResponse(response) as RestResponse<T>;
          }
        }

        // Record metrics
        this.recordMetrics(processedReq, response);

        // Retry on retryable status codes
        if (this.config.retryConfig.retryableStatuses.includes(fetchResponse.status) &&
            attempt < this.config.retryConfig.maxRetries) {
          retryCount++;
          await this.backoff(attempt);
          continue;
        }

        // Cache successful responses
        if (fetchResponse.ok) {
          this.cache.set(processedReq, response);
        }

        return response;
      } catch (err) {
        lastError = err instanceof Error ? err : new Error(String(err));

        for (const interceptor of this.interceptors) {
          if (interceptor.onError) interceptor.onError(lastError, processedReq);
        }

        const isRetryable = this.config.retryConfig.retryableErrors.some(e =>
          lastError!.message.includes(e)
        );

        if (isRetryable && attempt < this.config.retryConfig.maxRetries) {
          retryCount++;
          await this.backoff(attempt);
          continue;
        }
      }
    }

    this.metrics.totalRequests++;
    this.metrics.failureCount++;
    throw lastError ?? new Error('Request failed after all retries');
  }

  // ─── Convenience Methods ──────────────────────────────────────────────

  async get<T = unknown>(path: string, query?: Record<string, string | number | boolean>): Promise<RestResponse<T>> {
    return this.request<T>({ method: 'GET', path, query });
  }

  async post<T = unknown>(path: string, body?: unknown): Promise<RestResponse<T>> {
    return this.request<T>({ method: 'POST', path, body });
  }

  async put<T = unknown>(path: string, body?: unknown): Promise<RestResponse<T>> {
    return this.request<T>({ method: 'PUT', path, body });
  }

  async patch<T = unknown>(path: string, body?: unknown): Promise<RestResponse<T>> {
    return this.request<T>({ method: 'PATCH', path, body });
  }

  async delete<T = unknown>(path: string): Promise<RestResponse<T>> {
    return this.request<T>({ method: 'DELETE', path });
  }

  // ─── Batch Requests ───────────────────────────────────────────────────

  async batch(requests: BatchRequest[], concurrency: number = 5): Promise<BatchResponse[]> {
    const results: BatchResponse[] = [];
    const queue = [...requests];

    const worker = async () => {
      while (queue.length > 0) {
        const item = queue.shift()!;
        try {
          const response = await this.request(item.request);
          results.push({ id: item.id, response });
        } catch (err) {
          results.push({ id: item.id, error: err instanceof Error ? err.message : String(err) });
        }
      }
    };

    const workers = Array.from({ length: Math.min(concurrency, queue.length) }, () => worker());
    await Promise.all(workers);

    return results.sort((a, b) =>
      requests.findIndex(r => r.id === a.id) - requests.findIndex(r => r.id === b.id)
    );
  }

  // ─── Metrics ──────────────────────────────────────────────────────────

  getMetrics(): RequestMetrics {
    return {
      ...this.metrics,
      byEndpoint: new Map(this.metrics.byEndpoint),
    };
  }

  resetMetrics(): void {
    this.metrics = this.initMetrics();
    this.latencies = [];
  }

  // ─── Cache Management ─────────────────────────────────────────────────

  invalidateCache(pattern?: string): number {
    return this.cache.invalidate(pattern);
  }

  get cacheSize(): number {
    return this.cache.size;
  }

  // ─── Internals ────────────────────────────────────────────────────────

  private async backoff(attempt: number): Promise<void> {
    const delay = Math.min(
      this.config.retryConfig.baseDelayMs * Math.pow(2, attempt) + Math.random() * 100,
      this.config.retryConfig.maxDelayMs
    );
    await new Promise(resolve => setTimeout(resolve, delay));
  }

  private recordMetrics(req: RestRequest, res: RestResponse): void {
    this.metrics.totalRequests++;
    if (res.status >= 200 && res.status < 400) {
      this.metrics.successCount++;
    } else {
      this.metrics.failureCount++;
    }

    this.latencies.push(res.durationMs);
    if (this.latencies.length > 1000) this.latencies.shift();

    this.metrics.avgLatencyMs = this.latencies.reduce((a, b) => a + b, 0) / this.latencies.length;
    const sorted = [...this.latencies].sort((a, b) => a - b);
    this.metrics.p95LatencyMs = sorted[Math.floor(sorted.length * 0.95)] ?? 0;

    const endpoint = `${req.method} ${req.path}`;
    const endpointMetrics = this.metrics.byEndpoint.get(endpoint) ?? { count: 0, avgMs: 0, errors: 0 };
    endpointMetrics.count++;
    endpointMetrics.avgMs = (endpointMetrics.avgMs * (endpointMetrics.count - 1) + res.durationMs) / endpointMetrics.count;
    if (res.status >= 400) endpointMetrics.errors++;
    this.metrics.byEndpoint.set(endpoint, endpointMetrics);
  }

  private initMetrics(): RequestMetrics {
    return {
      totalRequests: 0,
      successCount: 0,
      failureCount: 0,
      cacheHits: 0,
      avgLatencyMs: 0,
      p95LatencyMs: 0,
      rateLimitHits: 0,
      byEndpoint: new Map(),
    };
  }
}

export default RESTAgent;
