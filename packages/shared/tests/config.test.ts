import path from "node:path";
import { describe, expect, it } from "vitest";
import { parsePermyxConfig, parsePermyxConfigFile } from "../src/index.js";

const VALID_YAML = `
schemaVersion: 1
target:
  name: sample-api
  version: 1.0.0
  port: 3000
setup:
  installCommand: pnpm install
  startCommand: node dist/index.js
healthCheck:
  method: GET
  path: /health
  timeoutMs: 5000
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

describe("permyx.yaml config parser & validator", () => {
  it("accepts a valid configuration", () => {
    const result = parsePermyxConfig(VALID_YAML);
    expect(result.success).toBe(true);
    if (result.success) {
      expect(result.data.target.name).toBe("sample-api");
      expect(result.data.target.port).toBe(3000);
      expect(result.data.identities.alice.email).toBe("alice@example.test");
      expect(result.data.resources).toHaveLength(1);
    }
  });

  it("validates the documented examples/permyx.yaml file", async () => {
    const examplePath = path.resolve(
      import.meta.dirname,
      "../../../examples/permyx.yaml",
    );
    const result = await parsePermyxConfigFile(examplePath);
    expect(result.success).toBe(true);
  });

  it("rejects missing required fields", () => {
    const missingAuth = VALID_YAML.replace(/auth:[\s\S]*?identities:/, "identities:");
    const result = parsePermyxConfig(missingAuth);
    expect(result.success).toBe(false);
    if (!result.success) {
      expect(result.errors.some((e) => e.path === "auth")).toBe(true);
    }
  });

  it("rejects invalid ports", () => {
    for (const badPort of [0, -1, 65536, 3000.5]) {
      const yaml = VALID_YAML.replace("port: 3000", `port: ${badPort}`);
      const result = parsePermyxConfig(yaml);
      expect(result.success).toBe(false);
    }
  });

  it("rejects invalid HTTP methods", () => {
    const yaml = VALID_YAML.replace("method: GET", "method: TRACE");
    const result = parsePermyxConfig(yaml);
    expect(result.success).toBe(false);
    if (!result.success) {
      expect(result.errors.some((e) => e.path === "healthCheck.method")).toBe(
        true,
      );
    }
  });

  it("rejects invalid paths (full URLs, protocol-relative, traversal, missing leading slash)", () => {
    for (const badPath of [
      "health",
      "http://localhost:3000/health",
      "//evil.example/health",
      "/api/../secret",
      "/api/health check",
    ]) {
      const yaml = VALID_YAML.replace("path: /health", `path: "${badPath}"`);
      const result = parsePermyxConfig(yaml);
      expect(result.success).toBe(false);
    }
  });

  it("rejects invalid timeout values", () => {
    for (const badTimeout of [0, -500, 300001, 12.5]) {
      const yaml = VALID_YAML.replace(
        "timeoutMs: 5000",
        `timeoutMs: ${badTimeout}`,
      );
      const result = parsePermyxConfig(yaml);
      expect(result.success).toBe(false);
    }
  });

  it("rejects empty commands", () => {
    const yaml = VALID_YAML.replace(
      "installCommand: pnpm install",
      'installCommand: "   "',
    );
    const result = parsePermyxConfig(yaml);
    expect(result.success).toBe(false);
  });

  it("rejects missing Alice or Bob identity", () => {
    const missingBob = VALID_YAML.replace(
      /bob:\n\s+email: bob@example\.test\n\s+password: fixture-bob-password/,
      "",
    );
    const result = parsePermyxConfig(missingBob);
    expect(result.success).toBe(false);
    if (!result.success) {
      expect(result.errors.some((e) => e.path.startsWith("identities"))).toBe(
        true,
      );
    }
  });

  it("rejects missing resource seed configuration", () => {
    const emptyResources = VALID_YAML.replace(
      /resources:[\s\S]*/,
      "resources: []",
    );
    const result = parsePermyxConfig(emptyResources);
    expect(result.success).toBe(false);
  });

  it("rejects unexpected configuration fields", () => {
    const withExtra = `${VALID_YAML}\nunexpectedTopLevel: true\n`;
    const result = parsePermyxConfig(withExtra);
    expect(result.success).toBe(false);
    if (!result.success) {
      expect(result.errors.some((e) => e.code === "unrecognized_keys")).toBe(
        true,
      );
    }
  });

  it("rejects malformed YAML", () => {
    const malformed = "schemaVersion: 1\ntarget:\n  name: [unclosed\n";
    const result = parsePermyxConfig(malformed);
    expect(result.success).toBe(false);
    if (!result.success) {
      expect(result.errors[0]?.code).toBe("yaml_syntax_error");
    }
  });

  it("rejects malicious or custom YAML tags", () => {
    const withJsTag = VALID_YAML.replace(
      "name: sample-api",
      'name: !!js/function "function() { throw new Error(\'pwned\'); }"',
    );
    const result = parsePermyxConfig(withJsTag);
    expect(result.success).toBe(false);

    const withCustomTag = VALID_YAML.replace(
      "name: sample-api",
      "name: !customTag sample-api",
    );
    const customResult = parsePermyxConfig(withCustomTag);
    expect(customResult.success).toBe(false);
  });

  it("treats command strings as inert data and never executes them", () => {
    const dangerousLookingCommand =
      '$(node -e "process.exit(99)") && echo ok';
    const yaml = VALID_YAML.replace(
      "installCommand: pnpm install",
      `installCommand: ${JSON.stringify(dangerousLookingCommand)}`,
    );
    const result = parsePermyxConfig(yaml);
    expect(result.success).toBe(true);
    if (result.success) {
      expect(result.data.setup.installCommand).toBe(dangerousLookingCommand);
    }
  });

  it("does not leak sensitive values in validation error messages", () => {
    const secretValue = "SUPER_SECRET_FIXTURE_TOKEN_12345";
    const invalidPasswordType = VALID_YAML.replace(
      "password: fixture-alice-password",
      `password: 12345`,
    );
    const result = parsePermyxConfig(invalidPasswordType);
    expect(result.success).toBe(false);
    if (!result.success) {
      const serialized = JSON.stringify(result.errors);
      expect(serialized).not.toContain(secretValue);
      expect(serialized).not.toContain("12345");
    }
  });
});
