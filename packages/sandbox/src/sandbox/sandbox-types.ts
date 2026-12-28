import type { PermyxConfig } from "@permyx/shared";

export const PERMYX_MANAGED_LABEL = "permyx.managed";
export const PERMYX_SANDBOX_ID_LABEL = "permyx.sandbox_id";
export const PERMYX_FIXTURE_LABEL = "permyx.fixture";

export type SandboxRuntimeMode = "gvisor" | "trusted-fixture-runc";

export type SandboxState =
  | "CREATED"
  | "STARTING"
  | "HEALTH_CHECKING"
  | "READY"
  | "STOPPING"
  | "DESTROYED";

export interface RuntimeDetectionReport {
  readonly dockerAvailable: boolean;
  readonly dockerError?: string;
  readonly composeAvailable: boolean;
  readonly composeVersion?: string;
  readonly composeError?: string;
  readonly availableRuntimes: readonly string[];
  readonly runscBinaryInstalled: boolean;
  readonly dockerRecognizesRunsc: boolean;
  readonly gvisorAvailable: boolean;
  readonly trustedFixtureRuncAvailable: boolean;
  readonly availableModes: readonly SandboxRuntimeMode[];
  readonly warnings: readonly string[];
}

export interface ResolvedRuntimePolicy {
  readonly mode: SandboxRuntimeMode;
  readonly dockerRuntime: "runsc" | "runc";
  readonly isolatedWithGvisor: boolean;
  readonly warning?: string;
}

export interface SandboxCreateOptions {
  readonly config: PermyxConfig;
  readonly composeFilePath: string;
  readonly runtimeMode: SandboxRuntimeMode;
  readonly allowTrustedFixtureRunc?: boolean;
  readonly startupTimeoutMs?: number;
  readonly healthCheckIntervalMs?: number;
  readonly fixtureName?: string;
}

export interface SandboxInstance {
  readonly id: string;
  readonly projectName: string;
  readonly state: SandboxState;
  readonly runtimeMode: SandboxRuntimeMode;
  readonly dockerRuntime: "runsc" | "runc";
  readonly isolatedWithGvisor: boolean;
  readonly apiPort: number;
  readonly fixtureName: string;
  readonly warnings: readonly string[];
  readonly createdAt: string;
  readonly updatedAt: string;
}

export class SandboxError extends Error {
  readonly code: string;
  readonly sandboxId?: string;

  constructor(code: string, message: string, sandboxId?: string) {
    super(message);
    this.name = "SandboxError";
    this.code = code;
    this.sandboxId = sandboxId;
  }
}

