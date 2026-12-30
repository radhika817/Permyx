import type { PermyxConfig } from "@permyx/shared";
import type { ControlledHttpExecutor } from "../executor/http-executor.js";
import {
  AttackEngineError,
  type ActorSession,
  type ExecutorActor,
  type HttpEvidenceRecord,
  type SessionProvider,
  type SupportedHttpMethod,
} from "../executor/types.js";
import { substituteIdentityTemplate } from "./template.js";
import { extractAuthToken } from "./token-extractor.js";

export type AuthActor = Exclude<ExecutorActor, "anonymous">;

export interface SessionManagerOptions {
  readonly config: PermyxConfig;
  readonly executor: ControlledHttpExecutor;
  readonly ttlMs?: number;
  readonly ignoreDuplicateRegistration?: boolean;
}

interface StoredSession {
  readonly actor: AuthActor;
  readonly headers: Readonly<Record<string, string>>;
  readonly knownSecrets: readonly string[];
  readonly issuedAt: number;
  readonly expiresAt?: number;
}

function toSupportedMethod(method: string): SupportedHttpMethod {
  switch (method) {
    case "GET":
    case "POST":
    case "PUT":
    case "PATCH":
    case "DELETE":
      return method;
    default:
      throw new AttackEngineError(
        "INVALID_CONFIG",
        `Unsupported HTTP method '${method}' for authentication endpoint`,
      );
  }
}

/**
 * Manages in-memory Alice and Bob authentication sessions.
 * Never persists tokens to disk, never logs credentials, and isolates
 * sessions strictly per identity.
 */
export class SessionManager implements SessionProvider {
  private readonly config: PermyxConfig;
  private readonly executor: ControlledHttpExecutor;
  private readonly ttlMs?: number;
  private readonly ignoreDuplicateRegistration: boolean;
  private readonly sessions = new Map<AuthActor, StoredSession>();
  private readonly inFlightAuth = new Map<
    AuthActor,
    Promise<readonly HttpEvidenceRecord[]>
  >();

  constructor(options: SessionManagerOptions) {
    this.config = options.config;
    this.executor = options.executor;
    this.ttlMs = options.ttlMs;
    this.ignoreDuplicateRegistration =
      options.ignoreDuplicateRegistration ?? true;
  }

  async authenticateAll(): Promise<readonly HttpEvidenceRecord[]> {
    const aliceEvidence = await this.authenticateActor("alice");
    const bobEvidence = await this.authenticateActor("bob");
    return [...aliceEvidence, ...bobEvidence];
  }

  /**
   * Authenticates `actor` (register + login). Concurrent calls for the same
   * actor are deduplicated to share a single in-flight authentication attempt,
   * while Alice and Bob remain independent and may authenticate concurrently.
   */
  authenticateActor(
    actor: AuthActor,
  ): Promise<readonly HttpEvidenceRecord[]> {
    const existing = this.inFlightAuth.get(actor);
    if (existing) {
      return existing;
    }

    const authPromise = this.performAuthenticateActor(actor).finally(() => {
      this.inFlightAuth.delete(actor);
    });
    this.inFlightAuth.set(actor, authPromise);
    return authPromise;
  }

  private async performAuthenticateActor(
    actor: AuthActor,
  ): Promise<readonly HttpEvidenceRecord[]> {
    // Invalidate any prior session so failed re-authentication never retains stale tokens.
    this.sessions.delete(actor);

    const identity =
      actor === "alice"
        ? this.config.identities.alice
        : this.config.identities.bob;
    const knownSecrets = [identity.password];
    const evidenceRecords: HttpEvidenceRecord[] = [];

    const registerPayload = substituteIdentityTemplate(
      this.config.auth.register.payloadTemplate,
      identity,
    );

    const registerResult = await this.executor.executeAuthRequest(
      {
        actor,
        method: toSupportedMethod(this.config.auth.register.method),
        path: this.config.auth.register.path,
        body: registerPayload,
        knownSecrets,
      },
      (raw) => ({ value: raw.status }),
    );
    evidenceRecords.push(registerResult.evidence);

    const regStatus = registerResult.status;
    const isRegSuccess = regStatus >= 200 && regStatus < 300;
    const isAllowedDuplicate =
      this.ignoreDuplicateRegistration && regStatus === 409;

    if (!isRegSuccess && !isAllowedDuplicate) {
      throw new AttackEngineError(
        "AUTH_REGISTRATION_FAILED",
        `Registration failed for '${actor}' with HTTP status ${regStatus}`,
      );
    }

    const loginPayload = substituteIdentityTemplate(
      this.config.auth.login.payloadTemplate,
      identity,
    );
    const extractionConfig = this.config.auth.login.tokenExtraction;

    const loginResult = await this.executor.executeAuthRequest(
      {
        actor,
        method: toSupportedMethod(this.config.auth.login.method),
        path: this.config.auth.login.path,
        body: loginPayload,
        knownSecrets,
      },
      (raw) => {
        if (raw.status < 200 || raw.status >= 300) {
          throw new AttackEngineError(
            "AUTH_LOGIN_FAILED",
            `Login failed for '${actor}' with HTTP status ${raw.status}`,
          );
        }
        const token = extractAuthToken(raw, extractionConfig);
        return { value: token, secretToRedact: token };
      },
    );
    evidenceRecords.push(loginResult.evidence);

    const token = loginResult.extracted;
    const outboundHeaders = this.buildSessionHeaders(token);
    const issuedAt = Date.now();

    this.sessions.set(actor, {
      actor,
      headers: outboundHeaders,
      knownSecrets: [identity.password, token],
      issuedAt,
      expiresAt: this.ttlMs !== undefined ? issuedAt + this.ttlMs : undefined,
    });

    return evidenceRecords;
  }

  async getSession(actor: ExecutorActor): Promise<ActorSession | undefined> {
    if (actor === "anonymous") {
      return undefined;
    }

    const stored = this.sessions.get(actor);
    if (!stored) {
      return undefined;
    }

    if (stored.expiresAt !== undefined && Date.now() >= stored.expiresAt) {
      this.sessions.delete(actor);
      return undefined;
    }

    return {
      actor: stored.actor,
      headers: stored.headers,
      knownSecrets: stored.knownSecrets,
    };
  }

  invalidate(actor: AuthActor): void {
    this.sessions.delete(actor);
  }

  clear(): void {
    this.sessions.clear();
  }

  private buildSessionHeaders(token: string): Record<string, string> {
    const extraction = this.config.auth.login.tokenExtraction;
    if (extraction.source === "cookie" && !extraction.headerName) {
      return {
        cookie: `${extraction.path}=${token}`,
      };
    }

    const headerName = extraction.headerName ?? "authorization";
    const headerValue = extraction.scheme
      ? `${extraction.scheme} ${token}`
      : token;

    return {
      [headerName.toLowerCase()]: headerValue,
    };
  }
}

