import { mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { DockerClient } from "@permyx/sandbox";
import { PERMYX_INFO } from "@permyx/shared";
import { describe, expect, it, vi } from "vitest";
import { runSandboxDoctor, runSandboxList } from "../src/commands/sandbox.js";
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

  it("rejects directory paths and oversized files in `permyx config validate`", async () => {
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "permyx-cli-sec-"));
    const oversizedPath = path.join(tmpDir, "oversized.yaml");
    await writeFile(oversizedPath, "x".repeat(1_048_577), "utf8");

    const program = createProgram();
    const stderrSpy = vi
      .spyOn(process.stderr, "write")
      .mockImplementation(() => true);
    const prevExitCode = process.exitCode;

    try {
      process.exitCode = undefined;
      await program.parseAsync([
        "node",
        "permyx",
        "config",
        "validate",
        "--file",
        tmpDir,
      ]);
      expect(process.exitCode).toBe(1);

      process.exitCode = undefined;
      await program.parseAsync([
        "node",
        "permyx",
        "config",
        "validate",
        "--file",
        oversizedPath,
      ]);
      expect(process.exitCode).toBe(1);

      const output = stderrSpy.mock.calls
        .map((call) => String(call[0]))
        .join("");
      expect(output).toContain("not a regular file");
      expect(output).toContain("exceeds the maximum allowed size");
    } finally {
      stderrSpy.mockRestore();
      process.exitCode = prevExitCode;
      await rm(tmpDir, { recursive: true, force: true });
    }
  });

  it("prints runtime diagnostics in `permyx sandbox doctor` and lists only Permyx resources", async () => {
    const mockClient = new DockerClient({
      async run(command, args) {
        if (command === "docker" && args[0] === "info") {
          return {
            stdout: JSON.stringify({ Runtimes: { runc: {} } }),
            stderr: "",
            exitCode: 0,
          };
        }
        if (command === "docker" && args[0] === "compose") {
          return { stdout: "2.40.3\n", stderr: "", exitCode: 0 };
        }
        if (command === "docker" && args[0] === "ps") {
          return { stdout: "", stderr: "", exitCode: 0 };
        }
        if (command === "docker" && args[0] === "network") {
          return { stdout: "", stderr: "", exitCode: 0 };
        }
        return { stdout: "", stderr: "not found", exitCode: 1 };
      },
    });

    const stdoutSpy = vi
      .spyOn(process.stdout, "write")
      .mockImplementation(() => true);

    try {
      await runSandboxDoctor(mockClient);
      await runSandboxList(mockClient);

      const output = stdoutSpy.mock.calls
        .map((call) => String(call[0]))
        .join("");
      expect(output).toContain("Permyx Sandbox Doctor");
      expect(output).toContain("gVisor mode available:   no");
      expect(output).toContain("No Permyx-managed sandbox resources found.");
    } finally {
      stdoutSpy.mockRestore();
    }
  });
});

