import { stat } from "node:fs/promises";
import path from "node:path";
import {
  MAX_CONFIG_FILE_BYTES,
  parsePermyxConfigFile,
} from "@permyx/shared";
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

  let fileStat;
  try {
    fileStat = await stat(resolvedPath);
  } catch (err) {
    const code =
      err instanceof Error && "code" in err ? String(err.code) : "STAT_ERROR";
    if (code === "ENOENT") {
      process.stderr.write(
        `Error: Configuration file not found at '${resolvedPath}'.\n`,
      );
    } else if (code === "EACCES" || code === "EPERM") {
      process.stderr.write(
        `Error: Permission denied accessing '${resolvedPath}'.\n`,
      );
    } else {
      process.stderr.write(
        `Error: Unable to inspect configuration file '${resolvedPath}' (${code}).\n`,
      );
    }
    process.exitCode = 1;
    return false;
  }

  if (!fileStat.isFile()) {
    process.stderr.write(
      `Error: Configuration path '${resolvedPath}' is not a regular file.\n`,
    );
    process.exitCode = 1;
    return false;
  }

  if (fileStat.size > MAX_CONFIG_FILE_BYTES) {
    process.stderr.write(
      `Error: Configuration file '${resolvedPath}' exceeds the maximum allowed size of 1 MiB (${MAX_CONFIG_FILE_BYTES} bytes).\n`,
    );
    process.exitCode = 1;
    return false;
  }

  const result = await parsePermyxConfigFile(resolvedPath);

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
