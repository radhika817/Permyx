import { describe, expect, it } from "vitest";
import {
  DockerClient,
  SandboxError,
  detectSandboxEnvironment,
  resolveRuntimePolicy,
  type CommandResult,
  type CommandRunner,
} from "../src/index.js";

function createMockRunner(
  handler: (command: string, args: readonly string[]) => CommandResult,
): CommandRunner {
  return {
    async run(command, args) {
      return handler(command, args);
    },
  };
}

describe("runtime detection & policy resolution", () => {
  it("reports Docker unavailable when docker info fails", async () => {
    const client = new DockerClient(
      createMockRunner((cmd, args) => {
        if (cmd === "docker" && args[0] === "info") {
          return { stdout: "", stderr: "Cannot connect to Docker daemon", exitCode: 1 };
        }
        return { stdout: "", stderr: "not found", exitCode: 1 };
      }),
    );

    const report = await detectSandboxEnvironment(client);
    expect(report.dockerAvailable).toBe(false);
    expect(report.gvisorAvailable).toBe(false);
    expect(report.trustedFixtureRuncAvailable).toBe(false);
    expect(report.availableModes).toEqual([]);
    expect(() => resolveRuntimePolicy(report, "gvisor")).toThrowError(SandboxError);
  });

  it("reports Compose unavailable when docker compose version fails", async () => {
    const client = new DockerClient(
      createMockRunner((cmd, args) => {
        if (cmd === "docker" && args[0] === "info") {
          return { stdout: JSON.stringify({ Runtimes: { runc: {} } }), stderr: "", exitCode: 0 };
        }
        if (cmd === "docker" && args[0] === "compose") {
          return { stdout: "", stderr: "unknown shorthand flag", exitCode: 1 };
        }
        return { stdout: "", stderr: "", exitCode: 1 };
      }),
    );

    const report = await detectSandboxEnvironment(client);
    expect(report.dockerAvailable).toBe(true);
    expect(report.composeAvailable).toBe(false);
    expect(report.availableModes).toEqual([]);
    expect(() =>
      resolveRuntimePolicy(report, "trusted-fixture-runc", true),
    ).toThrowError(/Docker Compose is unavailable/);
  });

  it("detects when runsc is unavailable and refuses gVisor mode without falling back", async () => {
    const client = new DockerClient(
      createMockRunner((cmd, args) => {
        if (cmd === "docker" && args[0] === "info") {
          return {
            stdout: JSON.stringify({ Runtimes: { runc: {}, "io.containerd.runc.v2": {} } }),
            stderr: "",
            exitCode: 0,
          };
        }
        if (cmd === "docker" && args[0] === "compose") {
          return { stdout: "2.40.3\n", stderr: "", exitCode: 0 };
        }
        if (cmd === "which" && args[0] === "runsc") {
          return { stdout: "", stderr: "not found", exitCode: 1 };
        }
        return { stdout: "", stderr: "", exitCode: 1 };
      }),
    );

    const report = await detectSandboxEnvironment(client);
    expect(report.runscBinaryInstalled).toBe(false);
    expect(report.dockerRecognizesRunsc).toBe(false);
    expect(report.gvisorAvailable).toBe(false);
    expect(report.trustedFixtureRuncAvailable).toBe(true);
    expect(report.availableModes).toEqual(["trusted-fixture-runc"]);
    expect(report.warnings.some((w) => w.includes("gVisor (runsc) isolation is unavailable"))).toBe(
      true,
    );

    expect(() => resolveRuntimePolicy(report, "gvisor")).toThrowError(
      /gVisor isolation is unavailable/,
    );
  });

  it("allows explicit trusted-fixture-runc mode only with explicit opt-in", async () => {
    const client = new DockerClient(
      createMockRunner((cmd, args) => {
        if (cmd === "docker" && args[0] === "info") {
          return { stdout: JSON.stringify({ Runtimes: { runc: {} } }), stderr: "", exitCode: 0 };
        }
        if (cmd === "docker" && args[0] === "compose") {
          return { stdout: "2.40.3\n", stderr: "", exitCode: 0 };
        }
        return { stdout: "", stderr: "", exitCode: 1 };
      }),
    );

    const report = await detectSandboxEnvironment(client);
    expect(() =>
      resolveRuntimePolicy(report, "trusted-fixture-runc", false),
    ).toThrowError(/allowTrustedFixtureRunc/);

    const policy = resolveRuntimePolicy(report, "trusted-fixture-runc", true);
    expect(policy.mode).toBe("trusted-fixture-runc");
    expect(policy.dockerRuntime).toBe("runc");
    expect(policy.isolatedWithGvisor).toBe(false);
    expect(policy.warning).toContain("do NOT provide gVisor");
  });

  it("enables gVisor mode when runsc binary is installed and recognized by Docker", async () => {
    const client = new DockerClient(
      createMockRunner((cmd, args) => {
        if (cmd === "docker" && args[0] === "info") {
          return {
            stdout: JSON.stringify({ Runtimes: { runc: {}, runsc: {} } }),
            stderr: "",
            exitCode: 0,
          };
        }
        if (cmd === "docker" && args[0] === "compose") {
          return { stdout: "2.40.3\n", stderr: "", exitCode: 0 };
        }
        if (cmd === "which" && args[0] === "runsc") {
          return { stdout: "/usr/bin/runsc\n", stderr: "", exitCode: 0 };
        }
        return { stdout: "", stderr: "", exitCode: 1 };
      }),
    );

    const report = await detectSandboxEnvironment(client);
    expect(report.gvisorAvailable).toBe(true);
    expect(report.availableModes).toContain("gvisor");

    const policy = resolveRuntimePolicy(report, "gvisor");
    expect(policy.mode).toBe("gvisor");
    expect(policy.dockerRuntime).toBe("runsc");
    expect(policy.isolatedWithGvisor).toBe(true);
  });
});

