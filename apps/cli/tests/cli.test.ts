import { mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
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

  it("validates a valid permyx.yaml via `permyx config validate --file`", async () => {
    const examplePath = path.resolve(
      import.meta.dirname,
      "../../../examples/permyx.yaml",
    );
    const program = createProgram();
    const stdoutSpy = vi
      .spyOn(process.stdout, "write")
      .mockImplementation(() => true);
    const prevExitCode = process.exitCode;
    process.exitCode = undefined;

    try {
      await program.parseAsync([
        "node",
        "permyx",
        "config",
        "validate",
        "--file",
        examplePath,
      ]);

      const output = stdoutSpy.mock.calls
        .map((call) => String(call[0]))
        .join("");
      expect(output).toContain("Valid configuration:");
      expect(output).toContain("acme-projects-api");
      expect(process.exitCode).toBeUndefined();
    } finally {
      stdoutSpy.mockRestore();
      process.exitCode = prevExitCode;
    }
  });

  it("reports failure when `permyx config validate` receives an invalid file", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "permyx-cli-test-"));
    const invalidPath = path.join(tmpDir, "invalid.yaml");
    await writeFile(invalidPath, "schemaVersion: 99\n", "utf8");

    const program = createProgram();
    const stderrSpy = vi
      .spyOn(process.stderr, "write")
      .mockImplementation(() => true);
    const prevExitCode = process.exitCode;
    process.exitCode = undefined;

    try {
      await program.parseAsync([
        "node",
        "permyx",
        "config",
        "validate",
        "--file",
        invalidPath,
      ]);

      const output = stderrSpy.mock.calls
        .map((call) => String(call[0]))
        .join("");
      expect(output).toContain("Invalid configuration");
      expect(process.exitCode).toBe(1);
    } finally {
      stderrSpy.mockRestore();
      process.exitCode = prevExitCode;
      await rm(tmpDir, { recursive: true, force: true });
    }
  });

  it("reports a clear error when `permyx config validate` cannot find the file", async () => {
    const program = createProgram();
    const stderrSpy = vi
      .spyOn(process.stderr, "write")
      .mockImplementation(() => true);
    const prevExitCode = process.exitCode;
    process.exitCode = undefined;

    try {
      await program.parseAsync([
        "node",
        "permyx",
        "config",
        "validate",
        "--file",
        "/nonexistent/permyx-missing.yaml",
      ]);

      const output = stderrSpy.mock.calls
        .map((call) => String(call[0]))
        .join("");
      expect(output).toContain("Configuration file not found");
      expect(process.exitCode).toBe(1);
    } finally {
      stderrSpy.mockRestore();
      process.exitCode = prevExitCode;
    }
  });
});

