import { mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  MAX_CONFIG_FILE_BYTES,
  parsePermyxConfig,
  parsePermyxConfigFile,
} from "../src/index.js";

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
    // 1. Identity password with invalid type
    const passwordSecret = "DUMMY_ALICE_PASS_SECRET_98765";
    const badPasswordYaml = VALID_YAML.replace(
      "password: fixture-alice-password",
      `password:\n      nested: "${passwordSecret}"`,
    );
    const passResult = parsePermyxConfig(badPasswordYaml);
    expect(passResult.success).toBe(false);
    if (!passResult.success) {
      expect(JSON.stringify(passResult.errors)).not.toContain(passwordSecret);
    }

    // 2. Nested tokenExtraction enum error
    const tokenSecret = "DUMMY_TOKEN_SOURCE_SECRET_54321";
    const badTokenSourceYaml = VALID_YAML.replace(
      "source: body",
      `source: "${tokenSecret}"`,
    );
    const tokenResult = parsePermyxConfig(badTokenSourceYaml);
    expect(tokenResult.success).toBe(false);
    if (!tokenResult.success) {
      expect(JSON.stringify(tokenResult.errors)).not.toContain(tokenSecret);
    }

    // 3. Array seed record containing apiKey on a failing validation path
    const apiKeySecret = "DUMMY_SEED_API_KEY_SECRET_11223";
    const badSeedApiKeyYaml = VALID_YAML.replace(
      "- title: Alice Project",
      `- title: Alice Project\n          apiKey: "${apiKeySecret}"`,
    ).replace("ownerField: ownerId", "ownerField: 123");
    const seedResult = parsePermyxConfig(badSeedApiKeyYaml);
    expect(seedResult.success).toBe(false);
    if (!seedResult.success) {
      expect(JSON.stringify(seedResult.errors)).not.toContain(apiKeySecret);
    }

    // 4. Malformed YAML containing a secret
    const malformedSecret = "DUMMY_MALFORMED_YAML_SECRET_99999";
    const malformedWithSecret = `${VALID_YAML}\nbadLine: [unclosed "${malformedSecret}"\n`;
    const malformedResult = parsePermyxConfig(malformedWithSecret);
    expect(malformedResult.success).toBe(false);
    if (!malformedResult.success) {
      const serialized = JSON.stringify(malformedResult.errors);
      expect(serialized).not.toContain(malformedSecret);
      expect(serialized).toContain("YAML syntax error");
    }
  });

  it("rejects adversarial endpoint paths across all endpoint fields while preserving valid paths", () => {
    const adversarialPaths = [
      "health",
      "https://evil.example/api",
      "//evil.example/api",
      "/\\evil.example",
      "/api\\..\\secret",
      "/api/\u0000health",
      "/api/\u001fhealth",
      "/api/health#fragment",
      "/api/health?query=1",
      "/api/../secret",
      "/api/./secret",
      "/api/%2e%2e/secret",
      "/api/%2E%2E/secret",
      "/api/%zz/health",
    ];

    const targets = [
      "path: /health",
      "path: /api/auth/register",
      "path: /api/auth/login",
      "path: /api/projects",
    ];

    for (const target of targets) {
      for (const badPath of adversarialPaths) {
        const yaml = VALID_YAML.replace(
          target,
          `path: ${JSON.stringify(badPath)}`,
        );
        const result = parsePermyxConfig(yaml);
        expect(result.success).toBe(false);
      }
    }

    const valid = parsePermyxConfig(VALID_YAML);
    expect(valid.success).toBe(true);
    if (valid.success) {
      expect(valid.data.healthCheck.path).toBe("/health");
      expect(valid.data.auth.register.path).toBe("/api/auth/register");
    }
  });

  it("rejects YAML anchors, aliases, duplicate keys, and dangerous object keys", () => {
    const withAnchor = VALID_YAML.replace(
      "name: sample-api",
      "name: &appName sample-api",
    );
    expect(parsePermyxConfig(withAnchor).success).toBe(false);

    const withAlias = VALID_YAML.replace(
      "name: sample-api",
      "name: &appName sample-api",
    ).replace("version: 1.0.0", "version: *appName");
    expect(parsePermyxConfig(withAlias).success).toBe(false);

    const withDuplicateKey = VALID_YAML.replace(
      "port: 3000",
      "port: 3000\n  port: 4000",
    );
    expect(parsePermyxConfig(withDuplicateKey).success).toBe(false);

    for (const dangerousKey of ["__proto__", "constructor", "prototype"]) {
      const nestedPayloadYaml = VALID_YAML.replace(
        'email: "{{email}}"',
        `email: "{{email}}"\n      ${dangerousKey}: bad`,
      );
      expect(parsePermyxConfig(nestedPayloadYaml).success).toBe(false);

      const seedArrayYaml = VALID_YAML.replace(
        "- title: Alice Project",
        `- title: Alice Project\n          ${dangerousKey}: bad`,
      );
      expect(parsePermyxConfig(seedArrayYaml).success).toBe(false);
    }
  });

  it("validates tokenExtraction paths, headerName, and scheme strictly", () => {
    const validNested = VALID_YAML.replace(
      "path: token",
      "path: data.access_token-v2\n      headerName: X-Auth-Token\n      scheme: Bearer",
    );
    expect(parsePermyxConfig(validNested).success).toBe(true);

    for (const badPath of [
      "data[0].token",
      "data['token']",
      "data token",
      "process.exit()",
      "__proto__.polluted",
      "data.constructor.name",
      "prototype",
    ]) {
      const yaml = VALID_YAML.replace(
        "path: token",
        `path: ${JSON.stringify(badPath)}`,
      );
      expect(parsePermyxConfig(yaml).success).toBe(false);
    }

    for (const badHeader of ["X Bad", "X-Bad: 1", "X-Bad\r\nInjected: 1"]) {
      const yaml = VALID_YAML.replace(
        "path: token",
        `path: token\n      headerName: ${JSON.stringify(badHeader)}`,
      );
      expect(parsePermyxConfig(yaml).success).toBe(false);
    }

    for (const badScheme of ["Bearer Token", "Bearer:1", "Bearer\nEvil"]) {
      const yaml = VALID_YAML.replace(
        "path: token",
        `path: token\n      scheme: ${JSON.stringify(badScheme)}`,
      );
      expect(parsePermyxConfig(yaml).success).toBe(false);
    }
  });

  it("rejects missing files, directory paths, and oversized configuration files", async () => {
    const missing = await parsePermyxConfigFile(
      "/nonexistent/permyx-config-missing.yaml",
    );
    expect(missing.success).toBe(false);
    if (!missing.success) {
      expect(missing.errors[0]?.code).toBe("file_not_found");
    }

    const tmpDir = await mkdtemp(path.join(os.tmpdir(), "permyx-sec-test-"));
    try {
      const dirResult = await parsePermyxConfigFile(tmpDir);
      expect(dirResult.success).toBe(false);
      if (!dirResult.success) {
        expect(dirResult.errors[0]?.code).toBe("not_a_file");
      }

      const oversizedPath = path.join(tmpDir, "oversized.yaml");
      await writeFile(
        oversizedPath,
        "a".repeat(MAX_CONFIG_FILE_BYTES + 1),
        "utf8",
      );
      const oversizedResult = await parsePermyxConfigFile(oversizedPath);
      expect(oversizedResult.success).toBe(false);
      if (!oversizedResult.success) {
        expect(oversizedResult.errors[0]?.code).toBe("file_too_large");
      }
    } finally {
      await rm(tmpDir, { recursive: true, force: true });
    }
  });
});
