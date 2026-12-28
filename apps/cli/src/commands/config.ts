import { access } from "node:fs/promises";
import path from "node:path";
import { parsePermyxConfigFile } from "@permyx/shared";
import type { Command } from "commander";

export interface ValidateConfigOptions {
  readonly file: string;
}

/**
 * Validates a `permyx.yaml` configuration file and writes human-readable
 * results to stdout/stderr. Sets `process.exitCode = 1` on failure.
 */
export async function runConfigValidate(
  fileOption = "permyx.yaml",
): Promise<boolean> {
  const resolvedPath = path.resolve(process.cwd(), fileOption);

  try {
    await access(resolvedPath);
  } catch {
    process.stderr.write(
      `Error: Configuration file not found at '${resolvedPath}'.\n`,
    );
    process.exitCode = 1;
    return false;
  }

  let result;
  try {
    result = await parsePermyxConfigFile(resolvedPath);
  } catch (err) {
    const reason = err instanceof Error ? err.message : "Unknown read error";
    process.stderr.write(
      `Error: Unable to read configuration file '${resolvedPath}': ${reason}\n`,
    );
    process.exitCode = 1;
    return false;
  }

  if (!result.success) {
    process.stderr.write(
      `Invalid configuration in '${resolvedPath}' (${result.errors.length} issue(s)):\n`,
    );
    for (const issue of result.errors) {
      process.stderr.write(`  - [${issue.path}] ${issue.message}\n`);
    }
    process.exitCode = 1;
    return false;
  }

  const { target, resources } = result.data;
  process.stdout.write(
    `Valid configuration: ${target.name} v${target.version} (port ${target.port}, ${resources.length} resource(s))\n`,
  );
  return true;
}

/**
 * Registers `permyx config` and its `validate` subcommand.
 */
export function registerConfigCommand(program: Command): void {
  const configCommand = program
    .command("config")
    .description("Inspect and validate permyx.yaml configuration files");

  configCommand
    .command("validate")
    .description("Validate a permyx.yaml configuration file against the schema")
    .option(
      "-f, --file <path>",
      "Path to the configuration file",
      "permyx.yaml",
    )
    .action(async (options: ValidateConfigOptions) => {
      await runConfigValidate(options.file);
    });
}

