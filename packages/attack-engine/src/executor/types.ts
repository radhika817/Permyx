export type ExecutorActor = "alice" | "bob" | "anonymous";

export type SupportedHttpMethod = "GET" | "POST" | "PUT" | "PATCH" | "DELETE";

export interface TargetScope {
  readonly sandboxId: string;
  readonly host: "127.0.0.1";
  readonly port: number;
  readonly protocol: "http";
  readonly origin: string;
}

export interface HttpRequestSpec {
  readonly actor: ExecutorActor;
  readonly method: SupportedHttpMethod;
  readonly path: string;
  readonly query?: Readonly<Record<string, string>>;
  readonly headers?: Readonly<Record<string, string>>;
  readonly body?: unknown;
  readonly timeoutMs?: number;
  readonly knownSecrets?: readonly string[];
}

export interface RedactedHttpRequestEvidence {
  readonly method: SupportedHttpMethod;
  readonly path: string;
  readonly headers: Readonly<Record<string, string | readonly string[]>>;
  readonly body: unknown;
}

export interface RedactedHttpResponseEvidence {
  readonly status: number;
  readonly headers: Readonly<Record<string, string | readonly string[]>>;
  readonly body: unknown;
  readonly bodyTruncated: boolean;
  readonly durationMs: number;
}

/**
 * Structured, redacted HTTP execution evidence.
 * `sha256` is a consistency digest over the canonicalized redacted evidence,
 * not a cryptographic signature or proof of origin.
 */
export interface HttpEvidenceRecord {
  readonly requestId: string;
  readonly sandboxId: string;
  readonly timestamp: string;
  readonly actor: ExecutorActor;
  readonly request: RedactedHttpRequestEvidence;
  readonly response: RedactedHttpResponseEvidence;
  readonly sha256: string;
}

export interface ControlledHttpExecutorOptions {
  readonly concurrencyLimit?: number;
  readonly defaultTimeoutMs?: number;
  readonly maxTimeoutMs?: number;
  readonly maxResponseBytes?: number;
  readonly sessionProvider?: SessionProvider;
}

/**
 * Minimal session boundary types for SessionManager.
 * Credentials are never stored in global state or public evidence types.
 */
export interface ActorSession {
  readonly actor: Exclude<ExecutorActor, "anonymous">;
  readonly headers: Readonly<Record<string, string>>;
  readonly knownSecrets?: readonly string[];
}

export interface SessionProvider {
  getSession(actor: ExecutorActor): Promise<ActorSession | undefined>;
}

export type AttackEngineErrorCode =
  | "SANDBOX_NOT_READY"
  | "SCOPE_VIOLATION"
  | "EXECUTOR_DISPOSED"
  | "REQUEST_TIMEOUT"
  | "TARGET_UNREACHABLE"
  | "INVALID_CONFIG"
  | "AUTH_TEMPLATE_ERROR"
  | "AUTH_REGISTRATION_FAILED"
  | "AUTH_LOGIN_FAILED"
  | "AUTH_TOKEN_EXTRACTION_FAILED"
  | "SEEDING_FAILED"
  | "UNSUPPORTED_RELATIONSHIP"
  | "UNSUPPORTED_ACTION";

export class AttackEngineError extends Error {
  readonly code: AttackEngineErrorCode;

  constructor(code: AttackEngineErrorCode, message: string) {
    super(message);
    this.name = "AttackEngineError";
    this.code = code;
  }
}

