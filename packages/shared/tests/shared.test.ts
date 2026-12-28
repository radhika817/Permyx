import { describe, expect, it } from "vitest";
import { PERMYX_INFO } from "../src/index.js";

describe("@permyx/shared", () => {
  it("exports package metadata with expected fields", () => {
    expect(PERMYX_INFO.name).toBe("Permyx");
    expect(PERMYX_INFO.version).toBe("0.1.0");
    expect(PERMYX_INFO.phase).toContain("Phase 1");
    expect(PERMYX_INFO.description).toContain("BOLA/IDOR");
    expect(PERMYX_INFO.targetRuntime).toBe("Node.js 26 LTS");
  });
});

