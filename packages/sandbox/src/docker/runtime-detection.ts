import {
  SandboxError,
  type ResolvedRuntimePolicy,
  type RuntimeDetectionReport,
  type SandboxRuntimeMode,
} from "../sandbox/sandbox-types.js";
import type { DockerClient } from "./docker-client.js";

/**
 * Inspects local Docker, Docker Compose, and gVisor (`runsc`) availability.
 * Never modifies Docker configuration or installs runtimes.
 */
export async function detectSandboxEnvironment(
  client: DockerClient,
): Promise<RuntimeDetectionReport> {
  const [dockerInfo, composeInfo, runscBinaryInstalled] = await Promise.all([
    client.getInfo(),
    client.getComposeVersion(),
    client.isRunscInstalled(),
  ]);

  const dockerRecognizesRunsc = dockerInfo.runtimes.includes("runsc");
  const gvisorAvailable =
    dockerInfo.reachable &&
    composeInfo.available &&
    runscBinaryInstalled &&
    dockerRecognizesRunsc;

  const trustedFixtureRuncAvailable =
    dockerInfo.reachable &&
    composeInfo.available &&
    dockerInfo.runtimes.includes("runc");

  const availableModes: SandboxRuntimeMode[] = [];
  if (gvisorAvailable) {
    availableModes.push("gvisor");
  }
  if (trustedFixtureRuncAvailable) {
    availableModes.push("trusted-fixture-runc");
  }

  const warnings: string[] = [];

  if (!dockerInfo.reachable) {
    warnings.push(
      `Docker daemon is not reachable: ${dockerInfo.error ?? "unknown error"}`,
    );
  }
  if (!composeInfo.available) {
    warnings.push(
      `Docker Compose v2 is not available: ${composeInfo.error ?? "unknown error"}`,
    );
  }
  if (!runscBinaryInstalled || !dockerRecognizesRunsc) {
    warnings.push(
      "gVisor (runsc) isolation is unavailable on this host. Ordinary runc containers share the host kernel and must only be used for trusted, self-authored fixtures.",
    );
  }

  return {
    dockerAvailable: dockerInfo.reachable,
    dockerError: dockerInfo.error,
    composeAvailable: composeInfo.available,
    composeVersion: composeInfo.version,
    composeError: composeInfo.error,
    availableRuntimes: dockerInfo.runtimes,
    runscBinaryInstalled,
    dockerRecognizesRunsc,
    gvisorAvailable,
    trustedFixtureRuncAvailable,
    availableModes,
    warnings,
  };
}

/**
 * Resolves and enforces the requested runtime mode.
 * Never silently falls back from `gvisor` to `runc`.
 */
export function resolveRuntimePolicy(
  report: RuntimeDetectionReport,
  requestedMode: SandboxRuntimeMode,
  allowTrustedFixtureRunc = false,
): ResolvedRuntimePolicy {
  if (!report.dockerAvailable) {
    throw new SandboxError(
      "DOCKER_UNAVAILABLE",
      `Docker daemon is unavailable: ${report.dockerError ?? "ensure Docker is running"}`,
    );
  }

  if (!report.composeAvailable) {
    throw new SandboxError(
      "COMPOSE_UNAVAILABLE",
      `Docker Compose is unavailable: ${report.composeError ?? "install Docker Compose v2"}`,
    );
  }

  if (requestedMode === "gvisor") {
    if (!report.gvisorAvailable) {
      const reasons: string[] = [];
      if (!report.runscBinaryInstalled) {
        reasons.push("runsc binary is not installed in PATH");
      }
      if (!report.dockerRecognizesRunsc) {
        reasons.push("Docker does not advertise the 'runsc' runtime");
      }
      throw new SandboxError(
        "GVISOR_UNAVAILABLE",
        `gVisor isolation is unavailable (${reasons.join("; ")}). Install gVisor (runsc) and register it in Docker, or explicitly opt into 'trusted-fixture-runc' mode for self-authored fixtures only.`,
      );
    }

    return {
      mode: "gvisor",
      dockerRuntime: "runsc",
      isolatedWithGvisor: true,
    };
  }

  if (!allowTrustedFixtureRunc) {
    throw new SandboxError(
      "TRUSTED_FIXTURE_OPT_IN_REQUIRED",
      "Running with 'runc' does NOT provide gVisor isolation. Set allowTrustedFixtureRunc: true to confirm you are running only trusted, self-authored fixtures.",
    );
  }

  if (!report.trustedFixtureRuncAvailable) {
    throw new SandboxError(
      "RUNC_UNAVAILABLE",
      "Docker 'runc' runtime is not available on this host.",
    );
  }

  return {
    mode: "trusted-fixture-runc",
    dockerRuntime: "runc",
    isolatedWithGvisor: false,
    warning:
      "Running in trusted-fixture-runc mode: containers use 'runc' and do NOT provide gVisor syscall/kernel isolation.",
  };
}

