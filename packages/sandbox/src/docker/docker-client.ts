import { execFile } from "node:child_process";
import { promisify } from "node:util";
import {
  PERMYX_MANAGED_LABEL,
  PERMYX_SANDBOX_ID_LABEL,
} from "../sandbox/sandbox-types.js";

const execFileAsync = promisify(execFile);

export interface CommandResult {
  readonly stdout: string;
  readonly stderr: string;
  readonly exitCode: number;
}

export interface CommandRunOptions {
  readonly cwd?: string;
  readonly env?: NodeJS.ProcessEnv;
  readonly timeoutMs?: number;
}

/**
 * Abstraction for executing binaries without a shell (`shell: false`).
 * Allows deterministic mocking in unit tests.
 */
export interface CommandRunner {
  run(
    command: string,
    args: readonly string[],
    options?: CommandRunOptions,
  ): Promise<CommandResult>;
}

export const defaultCommandRunner: CommandRunner = {
  async run(command, args, options) {
    try {
      const { stdout, stderr } = await execFileAsync(command, [...args], {
        cwd: options?.cwd,
        env: options?.env,
        timeout: options?.timeoutMs ?? 30_000,
        maxBuffer: 10 * 1024 * 1024,
      });
      return { stdout, stderr, exitCode: 0 };
    } catch (err) {
      const errorObj = err as {
        stdout?: string;
        stderr?: string;
        code?: number | string;
        message?: string;
      };
      return {
        stdout: errorObj.stdout ?? "",
        stderr: errorObj.stderr ?? errorObj.message ?? "Command failed",
        exitCode: typeof errorObj.code === "number" ? errorObj.code : 1,
      };
    }
  },
};

export interface DockerInfoResult {
  readonly reachable: boolean;
  readonly runtimes: readonly string[];
  readonly error?: string;
}

export interface DockerComposeVersionResult {
  readonly available: boolean;
  readonly version?: string;
  readonly error?: string;
}

export interface PermyxDockerResource {
  readonly id: string;
  readonly name: string;
  readonly status?: string;
  readonly labels: Readonly<Record<string, string>>;
}

export interface ComposeUpOptions {
  readonly composeFilePath: string;
  readonly projectName: string;
  readonly env: Readonly<Record<string, string>>;
  readonly timeoutMs?: number;
}

export interface ComposeDownOptions {
  readonly composeFilePath: string;
  readonly projectName: string;
  readonly timeoutMs?: number;
}

export interface ComposeExecOptions {
  readonly composeFilePath: string;
  readonly projectName: string;
  readonly service: string;
  readonly command: readonly string[];
  readonly env?: Readonly<Record<string, string>>;
  readonly timeoutMs?: number;
}

function parseLabelString(rawLabels: unknown): Record<string, string> {
  if (typeof rawLabels !== "string" || rawLabels.trim().length === 0) {
    return {};
  }
  const result: Record<string, string> = {};
  for (const entry of rawLabels.split(",")) {
    const eqIdx = entry.indexOf("=");
    if (eqIdx > 0) {
      const key = entry.slice(0, eqIdx).trim();
      const value = entry.slice(eqIdx + 1).trim();
      result[key] = value;
    }
  }
  return result;
}

/**
 * Safe wrapper around the Docker CLI. Never uses a shell and scopes
 * listing/removal operations strictly to `permyx.managed=true` resources.
 */
export class DockerClient {
  private readonly runner: CommandRunner;

  constructor(runner: CommandRunner = defaultCommandRunner) {
    this.runner = runner;
  }

  async getInfo(): Promise<DockerInfoResult> {
    const res = await this.runner.run("docker", [
      "info",
      "--format",
      "{{json .}}",
    ]);
    if (res.exitCode !== 0) {
      return {
        reachable: false,
        runtimes: [],
        error: res.stderr.trim() || "Docker daemon is not reachable",
      };
    }

    try {
      const parsed = JSON.parse(res.stdout) as {
        Runtimes?: Record<string, unknown>;
      };
      const runtimes = parsed.Runtimes ? Object.keys(parsed.Runtimes) : [];
      return { reachable: true, runtimes };
    } catch {
      return {
        reachable: false,
        runtimes: [],
        error: "Failed to parse Docker info output",
      };
    }
  }

  async getComposeVersion(): Promise<DockerComposeVersionResult> {
    const res = await this.runner.run("docker", [
      "compose",
      "version",
      "--short",
    ]);
    if (res.exitCode !== 0) {
      return {
        available: false,
        error: res.stderr.trim() || "Docker Compose is not available",
      };
    }
    return {
      available: true,
      version: res.stdout.trim(),
    };
  }

  async isRunscInstalled(): Promise<boolean> {
    const res = await this.runner.run("which", ["runsc"]);
    return res.exitCode === 0 && res.stdout.trim().length > 0;
  }

  async composeUp(options: ComposeUpOptions): Promise<CommandResult> {
    return this.runner.run(
      "docker",
      [
        "compose",
        "-f",
        options.composeFilePath,
        "-p",
        options.projectName,
        "up",
        "-d",
        "--remove-orphans",
      ],
      {
        env: { ...process.env, ...options.env },
        timeoutMs: options.timeoutMs ?? 120_000,
      },
    );
  }

  async composeDown(options: ComposeDownOptions): Promise<CommandResult> {
    return this.runner.run(
      "docker",
      [
        "compose",
        "-f",
        options.composeFilePath,
        "-p",
        options.projectName,
        "down",
        "--volumes",
        "--remove-orphans",
      ],
      {
        timeoutMs: options.timeoutMs ?? 60_000,
      },
    );
  }

  async composeExec(options: ComposeExecOptions): Promise<CommandResult> {
    const args: string[] = [
      "compose",
      "-f",
      options.composeFilePath,
      "-p",
      options.projectName,
      "exec",
      "-T",
    ];
    if (options.env) {
      for (const [key, value] of Object.entries(options.env)) {
        args.push("-e", `${key}=${value}`);
      }
    }
    args.push(options.service, ...options.command);

    return this.runner.run("docker", args, {
      timeoutMs: options.timeoutMs ?? 10_000,
    });
  }

  async listPermyxContainers(
    sandboxId?: string,
  ): Promise<PermyxDockerResource[]> {
    const args = [
      "ps",
      "-a",
      "--filter",
      `label=${PERMYX_MANAGED_LABEL}=true`,
    ];
    if (sandboxId) {
      args.push("--filter", `label=${PERMYX_SANDBOX_ID_LABEL}=${sandboxId}`);
    }
    args.push("--format", "{{json .}}");

    const res = await this.runner.run("docker", args);
    if (res.exitCode !== 0 || res.stdout.trim().length === 0) {
      return [];
    }

    const containers: PermyxDockerResource[] = [];
    for (const line of res.stdout.trim().split("\n")) {
      if (!line.trim()) continue;
      try {
        const row = JSON.parse(line) as {
          ID?: string;
          Names?: string;
          Status?: string;
          Labels?: string;
        };
        const labels = parseLabelString(row.Labels);
        if (labels[PERMYX_MANAGED_LABEL] !== "true") {
          continue;
        }
        containers.push({
          id: row.ID ?? "",
          name: row.Names ?? "",
          status: row.Status,
          labels,
        });
      } catch {
        // Ignore malformed NDJSON lines safely
      }
    }
    return containers;
  }

  async listPermyxNetworks(
    sandboxId?: string,
  ): Promise<PermyxDockerResource[]> {
    const args = [
      "network",
      "ls",
      "--filter",
      `label=${PERMYX_MANAGED_LABEL}=true`,
    ];
    if (sandboxId) {
      args.push("--filter", `label=${PERMYX_SANDBOX_ID_LABEL}=${sandboxId}`);
    }
    args.push("--format", "{{json .}}");

    const res = await this.runner.run("docker", args);
    if (res.exitCode !== 0 || res.stdout.trim().length === 0) {
      return [];
    }

    const networks: PermyxDockerResource[] = [];
    for (const line of res.stdout.trim().split("\n")) {
      if (!line.trim()) continue;
      try {
        const row = JSON.parse(line) as {
          ID?: string;
          Name?: string;
          Labels?: string;
        };
        const labels = parseLabelString(row.Labels);
        if (labels[PERMYX_MANAGED_LABEL] !== "true") {
          continue;
        }
        networks.push({
          id: row.ID ?? "",
          name: row.Name ?? "",
          labels,
        });
      } catch {
        // Ignore malformed NDJSON lines safely
      }
    }
    return networks;
  }

  async inspectContainerHealth(containerId: string): Promise<string> {
    const res = await this.runner.run("docker", [
      "inspect",
      "--format",
      "{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}",
      containerId,
    ]);
    if (res.exitCode !== 0) {
      return "unknown";
    }
    return res.stdout.trim() || "unknown";
  }

  async removePermyxContainers(
    containers: readonly PermyxDockerResource[],
  ): Promise<void> {
    const verifiedIds = containers
      .filter((c) => c.labels[PERMYX_MANAGED_LABEL] === "true" && c.id)
      .map((c) => c.id);
    if (verifiedIds.length === 0) {
      return;
    }
    await this.runner.run("docker", ["rm", "-f", ...verifiedIds]);
  }

  async removePermyxNetworks(
    networks: readonly PermyxDockerResource[],
  ): Promise<void> {
    const verifiedIds = networks
      .filter((n) => n.labels[PERMYX_MANAGED_LABEL] === "true" && n.id)
      .map((n) => n.id);
    if (verifiedIds.length === 0) {
      return;
    }
    await this.runner.run("docker", ["network", "rm", ...verifiedIds]);
  }
}

