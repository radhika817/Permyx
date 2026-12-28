import type { SandboxInstance, SandboxState } from "@permyx/sandbox";
import { describe, expect, it } from "vitest";
import {
  AttackEngineError,
  createTargetScope,
  validateRequestTarget,
} from "../src/index.js";

function makeSandbox(
  overrides: Partial<SandboxInstance> = {},
): SandboxInstance {
  return {
    id: "sbx-test-1",
    projectName: "permyx_sbx_test1",
    state: "READY",
    runtimeMode: "trusted-fixture-runc",
    dockerRuntime: "runc",
    isolatedWithGvisor: false,
    apiPort: 3100,
    fixtureName: "test-fixture",
    warnings: [],
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
    ...overrides,
  };
}

describe("scope-guard", () => {
  it("creates a loopback scope for a READY sandbox", () => {
    const scope = createTargetScope(makeSandbox({ apiPort: 4123 }));
    expect(scope.host).toBe("127.0.0.1");
    expect(scope.port).toBe(4123);
    expect(scope.protocol).toBe("http");
    expect(scope.origin).toBe("http://127.0.0.1:4123");
  });

  it("rejects sandboxes that are not in READY state", () => {
    const nonReadyStates: SandboxState[] = [
      "CREATED",
      "STARTING",
      "HEALTH_CHECKING",
      "STOPPING",
      "DESTROYED",
    ];
    for (const state of nonReadyStates) {
      expect(() => createTargetScope(makeSandbox({ state }))).toThrowError(
        AttackEngineError,
      );
    }
  });

  it("rejects invalid ports", () => {
    for (const apiPort of [0, -1, 65536, 3000.5]) {
      expect(() => createTargetScope(makeSandbox({ apiPort }))).toThrowError(
        AttackEngineError,
      );
    }
  });

  it("accepts valid relative paths and safely serializes query params", () => {
    const scope = createTargetScope(makeSandbox());
    expect(validateRequestTarget(scope, "/api/projects/123")).toBe(
      "/api/projects/123",
    );
    expect(
      validateRequestTarget(scope, "/api/projects", { limit: "10", q: "a b" }),
    ).toBe("/api/projects?limit=10&q=a+b");
  });

  it("rejects external URLs, protocol-relative URLs, wrong ports, traversal, and malformed paths", () => {
    const scope = createTargetScope(makeSandbox({ apiPort: 3100 }));
    const badPaths = [
      "https://evil.example/api",
      "http://127.0.0.1:3100/api",
      "http://127.0.0.1:9999/api",
      "//evil.example/api",
      "/api/../secret",
      "/api/%2e%2e/secret",
      "/api/%zz/bad",
      "/api/projects#frag",
      "/api/projects?raw=1",
      "/\\evil.example",
      "relative-no-slash",
    ];

    for (const badPath of badPaths) {
      expect(() => validateRequestTarget(scope, badPath)).toThrowError(
        AttackEngineError,
      );
    }
  });
});

