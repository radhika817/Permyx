import { randomUUID } from "node:crypto";
import type { SandboxInstance } from "@permyx/sandbox";
import { Pool } from "undici";
import type { RawAuthResponse } from "../auth/token-extractor.js";
import {
  computeEvidenceSha256,
  redactBody,
  redactHeaders,
} from "../evidence/redactor.js";
import { createTargetScope, validateRequestTarget } from "./scope-guard.js";
import {
  AttackEngineError,
  type ControlledHttpExecutorOptions,
  type HttpEvidenceRecord,
  type HttpRequestSpec,
  type SessionProvider,
  type TargetScope,
} from "./types.js";

export const DEFAULT_CONCURRENCY_LIMIT = 4;
export const DEFAULT_REQUEST_TIMEOUT_MS = 10_000;
export const MAX_REQUEST_TIMEOUT_MS = 60_000;
export const DEFAULT_MAX_RESPONSE_BYTES = 2 * 1024 * 1024; // 2 MiB

const DISALLOWED_CALLER_HEADERS = new Set([
  "host",
  "connection",
  "content-length",
  "transfer-encoding",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "trailers",
  "upgrade",
]);

function filterCallerHeaders(
  callerHeaders: Readonly<Record<string, string>> | undefined,
  trustedHost: string,
): Record<string, string> {
  const connectionNominated = new Set<string>();
  if (callerHeaders) {
    for (const [key, value] of Object.entries(callerHeaders)) {
      if (key.toLowerCase() === "connection") {
        for (const part of value.split(",")) {
          const token = part.trim().toLowerCase();
          if (token.length > 0) {
            connectionNominated.add(token);
          }
        }
      }
    }
  }

  const sanitized: Record<string, string> = {};
  if (callerHeaders) {
    for (const [key, value] of Object.entries(callerHeaders)) {
      const lower = key.toLowerCase();
      if (DISALLOWED_CALLER_HEADERS.has(lower)) continue;
      if (connectionNominated.has(lower)) continue;
      sanitized[key] = value;
    }
  }

  sanitized.host = trustedHost;
  return sanitized;
}

function applyManagedHeaders(
  rawHeaders: Record<string, string>,
  managedHeaders: Readonly<Record<string, string>>,
): void {
  const managedKeysLower = new Set(
    Object.keys(managedHeaders).map((k) => k.toLowerCase()),
  );
  for (const existingKey of Object.keys(rawHeaders)) {
    if (managedKeysLower.has(existingKey.toLowerCase())) {
      delete rawHeaders[existingKey];
    }
  }
  for (const [key, value] of Object.entries(managedHeaders)) {
    rawHeaders[key] = value;
  }
}

export interface AuthExtractionOutcome<T> {
  readonly value: T;
  readonly secretToRedact?: string;
}

export interface AuthExecutionResult<T> {
  readonly evidence: HttpEvidenceRecord;
  readonly extracted: T;
  readonly status: number;
}

/**
 * Executes controlled HTTP requests outside the sandbox against a single
 * loopback `TargetScope` using an Undici `Pool`.
 */
export class ControlledHttpExecutor {
  private readonly scope: TargetScope;
  private readonly pool: Pool;
  private readonly concurrencyLimit: number;
  private readonly defaultTimeoutMs: number;
  private readonly maxTimeoutMs: number;
  private readonly maxResponseBytes: number;
  private sessionProvider?: SessionProvider;
  private activeRequests = 0;
  private readonly waitQueue: Array<() => void> = [];
  private disposed = false;

  constructor(
    sandbox: SandboxInstance,
    options: ControlledHttpExecutorOptions = {},
  ) {
    this.scope = createTargetScope(sandbox);
    this.concurrencyLimit =
      options.concurrencyLimit ?? DEFAULT_CONCURRENCY_LIMIT;
    this.defaultTimeoutMs =
      options.defaultTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
    this.maxTimeoutMs = options.maxTimeoutMs ?? MAX_REQUEST_TIMEOUT_MS;
    this.maxResponseBytes =
      options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
    this.sessionProvider = options.sessionProvider;

    if (
      !Number.isInteger(this.concurrencyLimit) ||
      this.concurrencyLimit < 1
    ) {
      throw new AttackEngineError(
        "INVALID_CONFIG",
        "concurrencyLimit must be a positive integer",
      );
    }

    this.pool = new Pool(this.scope.origin, {
      connections: this.concurrencyLimit,
    });
  }

  get targetScope(): TargetScope {
    return this.scope;
  }

  get isDisposed(): boolean {
    return this.disposed;
  }

  setSessionProvider(provider: SessionProvider | undefined): void {
    if (this.disposed) {
      throw new AttackEngineError(
        "EXECUTOR_DISPOSED",
        "Cannot change sessionProvider after executor disposal",
      );
    }
    if (this.activeRequests > 0 || this.waitQueue.length > 0) {
      throw new AttackEngineError(
        "INVALID_CONFIG",
        "Cannot change sessionProvider while requests are active or queued",
      );
    }
    this.sessionProvider = provider;
  }

  async execute(spec: HttpRequestSpec): Promise<HttpEvidenceRecord> {
    const result = await this.performRequest(spec, true);
    return result.evidence;
  }

  /**
   * Executes an authentication request through the same `TargetScope`, `Pool`,
   * timeout, and response-size caps, exposing the raw response only to the
   * internal `onRawResponse` callback before evidence redaction.
   */
  async executeAuthRequest<T>(
    spec: HttpRequestSpec,
    onRawResponse: (raw: RawAuthResponse) => AuthExtractionOutcome<T>,
  ): Promise<AuthExecutionResult<T>> {
    const result = await this.performRequest(spec, false, onRawResponse);
    return {
      evidence: result.evidence,
      extracted: result.extracted as T,
      status: result.status,
    };
  }

  private async performRequest<T>(
    spec: HttpRequestSpec,
    attachSession: boolean,
    onRawResponse?: (raw: RawAuthResponse) => AuthExtractionOutcome<T>,
  ): Promise<{
    evidence: HttpEvidenceRecord;
    extracted: T | undefined;
    status: number;
  }> {
    if (this.disposed) {
      throw new AttackEngineError(
        "EXECUTOR_DISPOSED",
        "ControlledHttpExecutor has been disposed",
      );
    }

    const validatedPath = validateRequestTarget(
      this.scope,
      spec.path,
      spec.query,
    );

    const timeoutMs = spec.timeoutMs ?? this.defaultTimeoutMs;
    if (
      !Number.isInteger(timeoutMs) ||
      timeoutMs < 1 ||
      timeoutMs > this.maxTimeoutMs
    ) {
      throw new AttackEngineError(
        "INVALID_CONFIG",
        `timeoutMs must be an integer between 1 and ${this.maxTimeoutMs}`,
      );
    }

    await this.acquireSlot();
    const startedAt = Date.now();

    try {
      if (this.disposed) {
        throw new AttackEngineError(
          "EXECUTOR_DISPOSED",
          "ControlledHttpExecutor has been disposed",
        );
      }

      const rawHeaders = filterCallerHeaders(
        spec.headers,
        `127.0.0.1:${this.scope.port}`,
      );

      const session =
        attachSession && spec.actor !== "anonymous"
          ? await this.sessionProvider?.getSession(spec.actor)
          : undefined;

      if (session) {
        applyManagedHeaders(rawHeaders, session.headers);
      }

      let serializedBody: string | undefined;
      if (spec.body !== undefined) {
        if (typeof spec.body === "string") {
          serializedBody = spec.body;
        } else {
          serializedBody = JSON.stringify(spec.body);
          if (!hasHeaderCaseInsensitive(rawHeaders, "content-type")) {
            rawHeaders["content-type"] = "application/json";
          }
        }
      }

      // Undici Pool.request() does not follow redirects (3xx responses are returned as-is).
      const response = await this.pool.request({
        path: validatedPath,
        method: spec.method,
        headers: rawHeaders,
        body: serializedBody,
        headersTimeout: timeoutMs,
        bodyTimeout: timeoutMs,
        signal: AbortSignal.timeout(timeoutMs),
      });

      const chunks: Buffer[] = [];
      let totalBytes = 0;
      let bodyTruncated = false;

      for await (const rawChunk of response.body) {
        const chunk = Buffer.isBuffer(rawChunk)
          ? rawChunk
          : Buffer.from(rawChunk as Uint8Array);
        const remaining = this.maxResponseBytes - totalBytes;
        if (chunk.length > remaining) {
          if (remaining > 0) {
            chunks.push(chunk.subarray(0, remaining));
          }
          bodyTruncated = true;
          response.body.destroy();
          break;
        }
        chunks.push(chunk);
        totalBytes += chunk.length;
      }

      const durationMs = Date.now() - startedAt;
      const rawResponseText = Buffer.concat(chunks).toString("utf8");
      const contentTypeHeader = getHeaderCaseInsensitive(
        response.headers,
        "content-type",
      );
      const isJsonResponse =
        !bodyTruncated &&
        typeof contentTypeHeader === "string" &&
        contentTypeHeader.toLowerCase().includes("application/json") &&
        rawResponseText.trim().length > 0;

      let parsedResponseBody: unknown = rawResponseText;
      if (isJsonResponse) {
        try {
          parsedResponseBody = JSON.parse(rawResponseText);
        } catch {
          parsedResponseBody = rawResponseText;
        }
      }

      const knownSecrets: string[] = [
        ...(spec.knownSecrets ?? []),
        ...(session?.knownSecrets ?? []),
      ];

      let extracted: T | undefined;
      if (onRawResponse) {
        const outcome = onRawResponse({
          status: response.statusCode,
          headers: response.headers,
          body: parsedResponseBody,
          bodyTruncated,
        });
        extracted = outcome.value;
        if (outcome.secretToRedact) {
          knownSecrets.push(outcome.secretToRedact);
        }
      }

      const unsignedEvidence: Omit<HttpEvidenceRecord, "sha256"> = {
        requestId: randomUUID(),
        sandboxId: this.scope.sandboxId,
        timestamp: new Date().toISOString(),
        actor: spec.actor,
        request: {
          method: spec.method,
          path: validatedPath,
          headers: redactHeaders(rawHeaders, knownSecrets),
          body: redactBody(spec.body ?? null, knownSecrets),
        },
        response: {
          status: response.statusCode,
          headers: redactHeaders(response.headers, knownSecrets),
          body: redactBody(parsedResponseBody, knownSecrets),
          bodyTruncated,
          durationMs,
        },
      };

      return {
        evidence: {
          ...unsignedEvidence,
          sha256: computeEvidenceSha256(unsignedEvidence),
        },
        extracted,
        status: response.statusCode,
      };
    } catch (err) {
      if (err instanceof AttackEngineError) {
        throw err;
      }
      if (
        err instanceof Error &&
        (err.name === "TimeoutError" ||
          err.name === "AbortError" ||
          err.name === "HeadersTimeoutError" ||
          err.name === "BodyTimeoutError")
      ) {
        throw new AttackEngineError(
          "REQUEST_TIMEOUT",
          `HTTP request to '${validatedPath}' timed out after ${timeoutMs}ms`,
        );
      }
      throw new AttackEngineError(
        "TARGET_UNREACHABLE",
        `HTTP request to '${validatedPath}' failed: ${err instanceof Error ? err.message : "unknown error"}`,
      );
    } finally {
      this.releaseSlot();
    }
  }

  /**
   * Gracefully disposes the executor: immediately rejects new and queued
   * requests with `EXECUTOR_DISPOSED`, while allowing already in-flight
   * requests to complete before closing the Undici Pool.
   */
  async dispose(): Promise<void> {
    if (this.disposed) {
      return;
    }
    this.disposed = true;
    while (this.waitQueue.length > 0) {
      const next = this.waitQueue.shift();
      next?.();
    }
    await this.pool.close();
  }

  private acquireSlot(): Promise<void> {
    if (this.activeRequests < this.concurrencyLimit) {
      this.activeRequests += 1;
      return Promise.resolve();
    }
    return new Promise((resolve) => {
      this.waitQueue.push(() => {
        this.activeRequests += 1;
        resolve();
      });
    });
  }

  private releaseSlot(): void {
    this.activeRequests = Math.max(0, this.activeRequests - 1);
    const next = this.waitQueue.shift();
    next?.();
  }
}

function hasHeaderCaseInsensitive(
  headers: Readonly<Record<string, string>>,
  target: string,
): boolean {
  const lower = target.toLowerCase();
  return Object.keys(headers).some((k) => k.toLowerCase() === lower);
}

function getHeaderCaseInsensitive(
  headers: Readonly<Record<string, string | string[] | undefined>>,
  target: string,
): string | undefined {
  const lower = target.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower) {
      return Array.isArray(v) ? v[0] : v;
    }
  }
  return undefined;
}
