import { parsePermyxConfig } from "@permyx/shared";
import { describe, expect, it } from "vitest";
import {
  DockerClient,
  PERMYX_MANAGED_LABEL,
  PERMYX_SANDBOX_ID_LABEL,
  SandboxError,
  SandboxManager,
  type CommandResult,
  type CommandRunner,
} from "../src/index.js";

const VALID_CONFIG_YAML = `
schemaVersion: 1
target:
  name: fixture-app
  version: 0.1.0
  port: 3000
setup:
  installCommand: pnpm install
  startCommand: node dist/server.js
healthCheck:
  method: GET
  path: /health
  timeoutMs: 2000
auth:
  register:
    method: POST
    path: /api/auth/register
    payloadTemplate:
      email: "{{email}}"
      password: "{{password}}"
  login:
    method: POST
    path: /api/auth/login
    payloadTemplate:
      email: "{{email}}"
      password: "{{password}}"
    tokenExtraction:
      source: body
      path: token
identities:
  alice:
    email: alice@example.test
    password: fixture-alice-password
  bob:
    email: bob@example.test
    password: fixture-bob-password
resources:
  - name: project
    endpoint:
      create:
        method: POST
        path: /api/projects
      idField: _id
    ownerField: ownerId
    seed:
      alice:
        - title: Alice Project
      bob:
        - title: Bob Project
`;

function getValidConfig() {
  const parsed = parsePermyxConfig(VALID_CONFIG_YAML);
  if (!parsed.success) {
    throw new Error("Expected valid fixture config");
  }
  return parsed.data;
}

describe("SandboxManager lifecycle & cleanup", () => {
  it("completes full lifecycle CREATED -> READY -> DESTROYED in trusted-fixture-runc mode", async () => {
    const calls: string[] = [];
    let currentSandboxId = "";

    const runner: CommandRunner = {
      async run(command, args): Promise<CommandResult> {
        calls.push(`${command} ${args.join(" ")}`);
        if (command === "docker" && args[0] === "info") {
          return { stdout: JSON.stringify({ Runtimes: { runc: {} } }), stderr: "", exitCode: 0 };
        }
        if (command === "docker" && args[0] === "compose" && args[1] === "version") {
          return { stdout: "2.40.3\n", stderr: "", exitCode: 0 };
        }
        if (command === "docker" && args[0] === "compose" && args.includes("up")) {
          const pIdx = args.indexOf("-p");
          const proj = pIdx >= 0 ? args[pIdx + 1] ?? "" : "";
          currentSandboxId = proj.replace("permyx_sbx_", "");
          return { stdout: "", stderr: "", exitCode: 0 };
        }
        if (command === "docker" && args[0] === "compose" && args.includes("down")) {
          return { stdout: "", stderr: "", exitCode: 0 };
        }
        if (command === "docker" && args[0] === "ps") {
          return {
            stdout: JSON.stringify({
              ID: "cnt-123",
              Names: "fixture-api",
              Status: "Up",
              Labels: `${PERMYX_MANAGED_LABEL}=true,${PERMYX_SANDBOX_ID_LABEL}=${currentSandboxId}`,
            }),
            stderr: "",
            exitCode: 0,
          };
        }
        if (command === "docker" && args[0] === "inspect") {
          return { stdout: "healthy\n", stderr: "", exitCode: 0 };
        }
        return { stdout: "", stderr: "", exitCode: 0 };
      },
    };

    const manager = new SandboxManager(new DockerClient(runner));
    const created = await manager.create({
      config: getValidConfig(),
      composeFilePath: "infrastructure/compose/docker-compose.fixtures.yml",
      runtimeMode: "trusted-fixture-runc",
      allowTrustedFixtureRunc: true,
    });
    expect(created.state).toBe("CREATED");
    expect(created.isolatedWithGvisor).toBe(false);

    const ready = await manager.start(created.id);
    expect(ready.state).toBe("READY");

    const destroyed = await manager.destroy(created.id);
    expect(destroyed?.state).toBe("DESTROYED");

    // Idempotent second destroy call
    const secondDestroy = await manager.destroy(created.id);
    expect(secondDestroy?.state).toBe("DESTROYED");
    const downCalls = calls.filter((c) => c.includes("compose") && c.includes("down"));
    expect(downCalls).toHaveLength(1);
  });

  it("cleans up resources if docker compose up fails", async () => {
    const downCalls: string[] = [];
    const runner: CommandRunner = {
      async run(command, args): Promise<CommandResult> {
        if (command === "docker" && args[0] === "info") {
          return { stdout: JSON.stringify({ Runtimes: { runc: {} } }), stderr: "", exitCode: 0 };
        }
        if (command === "docker" && args[0] === "compose" && args[1] === "version") {
          return { stdout: "2.40.3\n", stderr: "", exitCode: 0 };
        }
        if (command === "docker" && args[0] === "compose" && args.includes("up")) {
          return { stdout: "", stderr: "port already allocated", exitCode: 1 };
        }
        if (command === "docker" && args[0] === "compose" && args.includes("down")) {
          downCalls.push(args.join(" "));
          return { stdout: "", stderr: "", exitCode: 0 };
        }
        return { stdout: "", stderr: "", exitCode: 0 };
      },
    };

    const manager = new SandboxManager(new DockerClient(runner));
    const created = await manager.create({
      config: getValidConfig(),
      composeFilePath: "infrastructure/compose/docker-compose.fixtures.yml",
      runtimeMode: "trusted-fixture-runc",
      allowTrustedFixtureRunc: true,
    });

    await expect(manager.start(created.id)).rejects.toThrowError(SandboxError);
    expect(manager.getSandbox(created.id)?.state).toBe("DESTROYED");
    expect(downCalls).toHaveLength(1);
  });

  it("cleans up resources on health-check timeout", async () => {
    const downCalls: string[] = [];
    const runner: CommandRunner = {
      async run(command, args): Promise<CommandResult> {
        if (command === "docker" && args[0] === "info") {
          return { stdout: JSON.stringify({ Runtimes: { runc: {} } }), stderr: "", exitCode: 0 };
        }
        if (command === "docker" && args[0] === "compose" && args[1] === "version") {
          return { stdout: "2.40.3\n", stderr: "", exitCode: 0 };
        }
        if (command === "docker" && args[0] === "compose" && args.includes("up")) {
          return { stdout: "", stderr: "", exitCode: 0 };
        }
        if (command === "docker" && args[0] === "compose" && args.includes("down")) {
          downCalls.push(args.join(" "));
          return { stdout: "", stderr: "", exitCode: 0 };
        }
        if (command === "docker" && args[0] === "ps") {
          return {
            stdout: JSON.stringify({
              ID: "cnt-starting",
              Names: "fixture-api",
              Status: "Up",
              Labels: `${PERMYX_MANAGED_LABEL}=true`,
            }),
            stderr: "",
            exitCode: 0,
          };
        }
        if (command === "docker" && args[0] === "inspect") {
          return { stdout: "starting\n", stderr: "", exitCode: 0 };
        }
        return { stdout: "", stderr: "", exitCode: 0 };
      },
    };

    const manager = new SandboxManager(new DockerClient(runner));
    const created = await manager.create({
      config: getValidConfig(),
      composeFilePath: "infrastructure/compose/docker-compose.fixtures.yml",
      runtimeMode: "trusted-fixture-runc",
      allowTrustedFixtureRunc: true,
      startupTimeoutMs: 40,
      healthCheckIntervalMs: 10,
    });

    await expect(manager.start(created.id)).rejects.toThrowError(
      /did not become ready/,
    );
    expect(manager.getSandbox(created.id)?.state).toBe("DESTROYED");
    expect(downCalls).toHaveLength(1);
  });

  it("never removes containers or networks lacking the permyx.managed=true label", async () => {
    const rmCalls: string[][] = [];
    const client = new DockerClient({
      async run(command, args): Promise<CommandResult> {
        if (command === "docker" && args[0] === "ps") {
          return {
            stdout: [
              JSON.stringify({
                ID: "unrelated-1",
                Names: "postgres-dev",
                Labels: "app=unrelated",
              }),
              JSON.stringify({
                ID: "permyx-1",
                Names: "fixture-api",
                Labels: `${PERMYX_MANAGED_LABEL}=true,${PERMYX_SANDBOX_ID_LABEL}=sbx1`,
              }),
            ].join("\n"),
            stderr: "",
            exitCode: 0,
          };
        }
        if (command === "docker" && args[0] === "network" && args[1] === "ls") {
          return {
            stdout: [
              JSON.stringify({
                ID: "net-unrelated",
                Name: "bridge",
                Labels: "",
              }),
              JSON.stringify({
                ID: "net-permyx",
                Name: "permyx_net",
                Labels: `${PERMYX_MANAGED_LABEL}=true`,
              }),
            ].join("\n"),
            stderr: "",
            exitCode: 0,
          };
        }
        if (command === "docker" && (args[0] === "rm" || args[1] === "rm")) {
          rmCalls.push([...args]);
        }
        return { stdout: "", stderr: "", exitCode: 0 };
      },
    });

    const containers = await client.listPermyxContainers();
    expect(containers.map((c) => c.id)).toEqual(["permyx-1"]);

    await client.removePermyxContainers([
      { id: "unrelated-1", name: "postgres-dev", labels: {} },
      ...containers,
    ]);

    const networks = await client.listPermyxNetworks();
    expect(networks.map((n) => n.id)).toEqual(["net-permyx"]);

    await client.removePermyxNetworks([
      { id: "net-unrelated", name: "bridge", labels: {} },
      ...networks,
    ]);

    expect(rmCalls).toEqual([
      ["rm", "-f", "permyx-1"],
      ["network", "rm", "net-permyx"],
    ]);
  });
});

