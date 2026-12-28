import {
  DockerClient,
  detectSandboxEnvironment,
} from "@permyx/sandbox";
import type { Command } from "commander";

/**
 * Inspects local Docker, Docker Compose, and gVisor (`runsc`) availability
 * and prints a structured diagnostic report.
 */
export async function runSandboxDoctor(
  client: DockerClient = new DockerClient(),
): Promise<void> {
  const report = await detectSandboxEnvironment(client);

  const lines: string[] = [
    "Permyx Sandbox Doctor",
    "---------------------",
    `Docker available:        ${report.dockerAvailable ? "yes" : "no"}`,
    `Docker Compose:          ${report.composeAvailable ? `yes (${report.composeVersion ?? "unknown"})` : "no"}`,
    `Available runtimes:      ${report.availableRuntimes.length > 0 ? report.availableRuntimes.join(", ") : "none"}`,
    `runsc binary installed:  ${report.runscBinaryInstalled ? "yes" : "no"}`,
    `Docker recognizes runsc: ${report.dockerRecognizesRunsc ? "yes" : "no"}`,
    `gVisor mode available:   ${report.gvisorAvailable ? "yes" : "no"}`,
    `Available modes:         ${report.availableModes.length > 0 ? report.availableModes.join(", ") : "none"}`,
  ];

  if (report.warnings.length > 0) {
    lines.push("", "Security warnings:");
    for (const warning of report.warnings) {
      lines.push(`  - ${warning}`);
    }
  }

  process.stdout.write(`${lines.join("\n")}\n`);
}

/**
 * Lists only Permyx-managed Docker containers and networks (`permyx.managed=true`).
 */
export async function runSandboxList(
  client: DockerClient = new DockerClient(),
): Promise<void> {
  const info = await client.getInfo();
  if (!info.reachable) {
    process.stderr.write(
      `Error: Docker daemon is not reachable (${info.error ?? "unknown error"}).\n`,
    );
    process.exitCode = 1;
    return;
  }

  const [containers, networks] = await Promise.all([
    client.listPermyxContainers(),
    client.listPermyxNetworks(),
  ]);

  if (containers.length === 0 && networks.length === 0) {
    process.stdout.write("No Permyx-managed sandbox resources found.\n");
    return;
  }

  const lines: string[] = ["Permyx-managed sandbox resources:"];
  if (containers.length > 0) {
    lines.push("  Containers:");
    for (const container of containers) {
      const sbxId = container.labels["permyx.sandbox_id"] ?? "unknown";
      lines.push(
        `    - ${container.name} (${container.id}) [sandbox=${sbxId}, status=${container.status ?? "unknown"}]`,
      );
    }
  }
  if (networks.length > 0) {
    lines.push("  Networks:");
    for (const network of networks) {
      const sbxId = network.labels["permyx.sandbox_id"] ?? "unknown";
      lines.push(`    - ${network.name} (${network.id}) [sandbox=${sbxId}]`);
    }
  }

  process.stdout.write(`${lines.join("\n")}\n`);
}

/**
 * Registers `permyx sandbox` subcommands (`doctor`, `list`).
 */
export function registerSandboxCommand(program: Command): void {
  const sandboxCommand = program
    .command("sandbox")
    .description("Inspect local sandbox runtimes and Permyx-managed resources");

  sandboxCommand
    .command("doctor")
    .description(
      "Check Docker, Docker Compose, and gVisor (runsc) runtime availability",
    )
    .action(async () => {
      await runSandboxDoctor();
    });

  sandboxCommand
    .command("list")
    .description("List Permyx-managed sandbox containers and networks")
    .action(async () => {
      await runSandboxList();
    });
}

