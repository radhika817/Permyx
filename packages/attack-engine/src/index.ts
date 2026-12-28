export {
  SessionManager,
  type AuthActor,
  type SessionManagerOptions,
} from "./auth/session-manager.js";

export { substituteIdentityTemplate } from "./auth/template.js";

export {
  extractAuthToken,
  type RawAuthResponse,
  type TokenExtractionConfig,
} from "./auth/token-extractor.js";

export {
  REDACTED_VALUE,
  canonicalizeJson,
  computeEvidenceSha256,
  redactBody,
  redactHeaders,
} from "./evidence/redactor.js";

export {
  ControlledHttpExecutor,
  DEFAULT_CONCURRENCY_LIMIT,
  DEFAULT_MAX_RESPONSE_BYTES,
  DEFAULT_REQUEST_TIMEOUT_MS,
  MAX_REQUEST_TIMEOUT_MS,
} from "./executor/http-executor.js";

export {
  createTargetScope,
  validateRequestTarget,
} from "./executor/scope-guard.js";

export {
  AttackEngineError,
  type ActorSession,
  type AttackEngineErrorCode,
  type ControlledHttpExecutorOptions,
  type ExecutorActor,
  type HttpEvidenceRecord,
  type RedactedHttpRequestEvidence,
  type RedactedHttpResponseEvidence,
  type HttpRequestSpec,
  type SessionProvider,
  type SupportedHttpMethod,
  type TargetScope,
} from "./executor/types.js";

