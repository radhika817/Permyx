import { PERMYX_INFO } from "@permyx/shared";
import { Command } from "commander";
import { registerConfigCommand } from "./commands/config.js";
import { registerInfoCommand } from "./commands/info.js";
import { registerSandboxCommand } from "./commands/sandbox.js";

/**
 * Builds and configures the root `permyx` CLI program.
 */
export function createProgram(): Command {
  const program = new Command();

  program
    .name("permyx")
    .description(PERMYX_INFO.description)
    .version(PERMYX_INFO.version, "-V, --version", "Display the CLI version");

  registerInfoCommand(program);
  registerConfigCommand(program);
  registerSandboxCommand(program);

  return program;
}

