import { PERMYX_INFO } from "@permyx/shared";
import { describe, expect, it, vi } from "vitest";
import { createProgram } from "../src/program.js";

describe("@permyx/cli", () => {
  it("displays help output with available commands", () => {
    const program = createProgram();
    const helpText = program.helpInformation();

    expect(helpText).toContain("Usage: permyx");
    expect(helpText).toContain("info");
    expect(helpText).toContain("--version");
    expect(helpText).toContain("--help");
  });

  it("displays the CLI version", () => {
    const program = createProgram();
    let capturedOutput = "";

    program.exitOverride();
    program.configureOutput({
      writeOut: (str) => {
        capturedOutput += str;
      },
      writeErr: (str) => {
        capturedOutput += str;
      },
    });

    expect(() => program.parse(["node", "permyx", "--version"])).toThrow();
    expect(capturedOutput.trim()).toBe(PERMYX_INFO.version);
  });

  it("displays Permyx info on `permyx info`", async () => {
    const program = createProgram();
    const writeSpy = vi
      .spyOn(process.stdout, "write")
      .mockImplementation(() => true);

    try {
      await program.parseAsync(["node", "permyx", "info"]);

      const output = writeSpy.mock.calls.map((call) => String(call[0])).join("");
      expect(output).toContain(PERMYX_INFO.name);
      expect(output).toContain(PERMYX_INFO.phase);
      expect(output).toContain(PERMYX_INFO.description);
    } finally {
      writeSpy.mockRestore();
    }
  });
});

