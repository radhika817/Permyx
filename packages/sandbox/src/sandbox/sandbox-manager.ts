import { randomUUID } from "node:crypto";
import { permyxConfigSchema } from "@permyx/shared";
import type { DockerClient } from "../docker/docker-client.js";
import {
  detectSandboxEnvironment,
  resolveRuntimePolicy,
} from "../docker/runtime-detection.js";
import { cleanupSandboxResources } from "./sandbox-cleanup.js";
import {
  SandboxError,
  type SandboxCreateOptions,
  type SandboxInstance,
  type SandboxState,
} from "./sandbox-types.js";

const DEFAULT_STARTUP_TIMEOUT_MS = 60_000;
const DEFAULT_HEALTH_INTERVAL_MS = 500;

interface ManagedSandboxRecord {
  instance: SandboxInstance;
  composeFilePath: string;
  startupTimeoutMs: number;
  healthCheckIntervalMs: number;
}

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new SandboxError("SANDBOX_ABORTED", "Sandbox operation aborted"));
      return;
    }

    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);

    const onAbort = () => {
      clearTimeout(timer);
      reject(new SandboxError("SANDBOX_ABORTED", "Sandbox operation aborted"));
    };

    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

/**
 * Manages the full lifecycle of disposable local Permyx sandboxes:
 * CREATED -> STARTING -> HEALTH_CHECKING -> READY -> STOPPING -> DESTROYED.
 */
export class SandboxManager {
  private readonly client: DockerClient;
  private readonly sandboxes = new Map<string, ManagedSandboxRecord>();

  constructor(client: DockerClient) {
    this.client = client;
  }

  /**
   * Validates inputs and registers a sandbox in the `CREATED` state.
   * Does not execute target `installCommand` or `startCommand` on the host.
   */
  async create(options: SandboxCreateOptions): Promise<SandboxInstance> {
    const configValidation = permyxConfigSchema.safeParse(options.config);
    if (!configValidation.success) {
      throw new SandboxError(
        "INVALID_CONFIG",
        "Target permyx.yaml configuration failed schema validation",
      );
    }

    const envReport = await detectSandboxEnvironment(this.client);
    const policy = resolveRuntimePolicy(
      envReport,
      options.runtimeMode,
      options.allowTrustedFixtureRunc ?? false,
    );

    const id = randomUUID().replace(/-/g, "").slice(0, 12);
    const projectName = `permyx_sbx_${id}`;
    const now = new Date().toISOString();
    const warnings = policy.warning ? [policy.warning] : [];

    const instance: SandboxInstance = {
      id,
      projectName,
      state: "CREATED",
      runtimeMode: policy.mode,
      dockerRuntime: policy.dockerRuntime,
      isolatedWithGvisor: policy.isolatedWithGvisor,
      apiPort: configValidation.data.target.port,
      fixtureName: options.fixtureName ?? configValidation.data.target.name,
      warnings,
      createdAt: now,
      updatedAt: now,
    };

    this.sandboxes.set(id, {
      instance,
      composeFilePath: options.composeFilePath,
      startupTimeoutMs:
        options.startupTimeoutMs ??
        Math.max(
          configValidation.data.healthCheck.timeoutMs,
          DEFAULT_STARTUP_TIMEOUT_MS,
        ),
      healthCheckIntervalMs:
        options.healthCheckIntervalMs ?? DEFAULT_HEALTH_INTERVAL_MS,
    });

    return instance;
  }

  /**
   * Starts the sandbox containers and polls readiness until `READY`.
   * Any failure or cancellation triggers idempotent cleanup.
   */
  async start(
    sandboxId: string,
    signal?: AbortSignal,
  ): Promise<SandboxInstance> {
    const record = this.getRecordOrThrow(sandboxId);

    try {
      this.throwIfAborted(signal, sandboxId);
      this.updateState(record, "STARTING");

      const upResult = await this.client.composeUp({
        composeFilePath: record.composeFilePath,
        projectName: record.instance.projectName,
        env: {
          PERMYX_SANDBOX_ID: record.instance.id,
          PERMYX_FIXTURE: record.instance.fixtureName,
          PERMYX_DOCKER_RUNTIME: record.instance.dockerRuntime,
          PERMYX_TARGET_PORT: String(record.instance.apiPort),
        },
        timeoutMs: record.startupTimeoutMs,
      });

      if (upResult.exitCode !== 0) {
        throw new SandboxError(
          "SANDBOX_START_FAILED",
          `Failed to start sandbox '${sandboxId}': ${upResult.stderr.trim() || "docker compose up failed"}`,
          sandboxId,
        );
      }

      this.throwIfAborted(signal, sandboxId);
      this.updateState(record, "HEALTH_CHECKING");

      await this.waitForReadiness(record, signal);

      this.updateState(record, "READY");
      return record.instance;
    } catch (err) {
      await this.cleanupOnFailure(record);
      if (err instanceof SandboxError) {
        throw err;
      }
      throw new SandboxError(
        "SANDBOX_START_FAILED",
        err instanceof Error ? err.message : "Unknown sandbox startup failure",
        sandboxId,
      );
    }
  }

  /**
   * Checks whether all Permyx-owned containers for `sandboxId` are healthy/running.
   */
  async checkReadiness(sandboxId: string): Promise<boolean> {
    this.getRecordOrThrow(sandboxId);
    const containers = await this.client.listPermyxContainers(sandboxId);
    if (containers.length === 0) {
      return false;
    }

    for (const container of containers) {
      const health = await this.client.inspectContainerHealth(container.id);
      if (health !== "healthy" && health !== "running") {
        return false;
      }
    }
    return true;
  }

  /**
   * Stops and removes all Permyx-owned resources for `sandboxId`.
   * Idempotent: calling multiple times on an already destroyed sandbox is safe.
   */
  async destroy(sandboxId: string): Promise<SandboxInstance | undefined> {
    const record = this.sandboxes.get(sandboxId);
    if (!record) {
      return undefined;
    }

    if (record.instance.state === "DESTROYED") {
      return record.instance;
    }

    this.updateState(record, "STOPPING");
    await cleanupSandboxResources(this.client, {
      sandboxId: record.instance.id,
      projectName: record.instance.projectName,
      composeFilePath: record.composeFilePath,
    });
    this.updateState(record, "DESTROYED");
    return record.instance;
  }

  getSandbox(sandboxId: string): SandboxInstance | undefined {
    return this.sandboxes.get(sandboxId)?.instance;
  }

  private async waitForReadiness(
    record: ManagedSandboxRecord,
    signal?: AbortSignal,
  ): Promise<void> {
    const deadline = Date.now() + record.startupTimeoutMs;

    while (Date.now() < deadline) {
      this.throwIfAborted(signal, record.instance.id);
      const ready = await this.checkReadiness(record.instance.id);
      if (ready) {
        return;
      }
      await sleep(record.healthCheckIntervalMs, signal);
    }

    throw new SandboxError(
      "SANDBOX_HEALTH_TIMEOUT",
      `Sandbox '${record.instance.id}' did not become ready within ${record.startupTimeoutMs}ms`,
      record.instance.id,
    );
  }

  private async cleanupOnFailure(record: ManagedSandboxRecord): Promise<void> {
    this.updateState(record, "STOPPING");
    try {
      await cleanupSandboxResources(this.client, {
        sandboxId: record.instance.id,
        projectName: record.instance.projectName,
        composeFilePath: record.composeFilePath,
      });
    } finally {
      this.updateState(record, "DESTROYED");
    }
  }

  private getRecordOrThrow(sandboxId: string): ManagedSandboxRecord {
    const record = this.sandboxes.get(sandboxId);
    if (!record) {
      throw new SandboxError(
        "SANDBOX_NOT_FOUND",
        `Sandbox '${sandboxId}' does not exist`,
        sandboxId,
      );
    }
    return record;
  }

  private updateState(
    record: ManagedSandboxRecord,
    state: SandboxState,
  ): void {
    record.instance = {
      ...record.instance,
      state,
      updatedAt: new Date().toISOString(),
    };
  }

  private throwIfAborted(signal: AbortSignal | undefined, sandboxId: string): void {
    if (signal?.aborted) {
      throw new SandboxError(
        "SANDBOX_ABORTED",
        `Sandbox '${sandboxId}' operation was cancelled`,
        sandboxId,
      );
    }
  }
}

