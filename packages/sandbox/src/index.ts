export {
  DEFAULT_FIXTURE_DB_NAME,
  DEFAULT_FIXTURE_DB_SERVICE,
  DEFAULT_MONGO_QUERY_TIMEOUT_MS,
  MongoStateInspector,
  type MongoResourceMapping,
  type MongoStateInspectorOptions,
} from "./database/mongo-state-inspector.js";

export {
  compareMongoSnapshots,
  normalizeMongoDocument,
  normalizeMongoValue,
  type MongoStateComparison,
  type SnapshotChangeKind,
} from "./database/normalizer.js";

export {
  DockerClient,
  defaultCommandRunner,
  type CommandResult,
  type CommandRunOptions,
  type CommandRunner,
  type ComposeDownOptions,
  type ComposeExecOptions,
  type ComposeUpOptions,
  type DockerComposeVersionResult,
  type DockerInfoResult,
  type PermyxDockerResource,
} from "./docker/docker-client.js";

export {
  detectSandboxEnvironment,
  resolveRuntimePolicy,
} from "./docker/runtime-detection.js";

export {
  cleanupSandboxResources,
  type CleanupOptions,
} from "./sandbox/sandbox-cleanup.js";

export { SandboxManager } from "./sandbox/sandbox-manager.js";

export {
  PERMYX_FIXTURE_LABEL,
  PERMYX_MANAGED_LABEL,
  PERMYX_SANDBOX_ID_LABEL,
  SandboxError,
  type ResolvedRuntimePolicy,
  type RuntimeDetectionReport,
  type SandboxCreateOptions,
  type SandboxInstance,
  type SandboxRuntimeMode,
  type SandboxState,
} from "./sandbox/sandbox-types.js";

