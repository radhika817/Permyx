import { PERMYX_INFO } from "@permyx/shared";
import type { Command } from "commander";

/**
 * Formats the platform summary printed by `permyx info`.
 */
export function formatInfoOutput(): string {
  return [
    `${PERMYX_INFO.name} v${PERMYX_INFO.version}`,
    `Phase: ${PERMYX_INFO.phase}`,
    `Description: ${PERMYX_INFO.description}`,
  ].join("\n");
}

/**
 * Registers the `info` subcommand on the root Commander program.
 */
export function registerInfoCommand(program: Command): void {
  program
    .command("info")
    .description("Display Permyx platform name, current phase, and description")
    .action(() => {
      process.stdout.write(`${formatInfoOutput()}\n`);
    });
}

