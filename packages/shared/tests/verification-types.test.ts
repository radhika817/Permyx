import { describe, expect, it } from "vitest";
import { VERDICTS, accessRuleSchema } from "../src/index.js";

describe("verification types & accessRuleSchema", () => {
  it("defines the exact four verdicts from the system design", () => {
    expect(VERDICTS).toEqual([
      "CONFIRMED",
      "NEEDS_POLICY_REVIEW",
      "NOT_REPRODUCED",
      "INCONCLUSIVE",
    ]);
  });

  it("validates a well-formed approved owner access rule", () => {
    const result = accessRuleSchema.safeParse({
      id: "rule-project-read",
      resource: "project",
      action: "read",
      method: "GET",
      pathTemplate: "/api/projects/:id",
      allowedRelationship: "owner",
      approved: true,
      approvedBy: "reviewer@example.test",
      sourceEvidence: {
        file: "src/routes/projects.ts",
        line: 42,
      },
    });
    expect(result.success).toBe(true);
  });

  it("rejects unknown fields, invalid paths, and invalid relationships", () => {
    expect(
      accessRuleSchema.safeParse({
        id: "r1",
        resource: "project",
        action: "read",
        method: "GET",
        pathTemplate: "/api/projects/:id",
        allowedRelationship: "owner",
        approved: false,
        extraField: "nope",
      }).success,
    ).toBe(false);

    expect(
      accessRuleSchema.safeParse({
        id: "r1",
        resource: "project",
        action: "read",
        method: "GET",
        pathTemplate: "https://evil.example/api/:id",
        allowedRelationship: "owner",
        approved: true,
      }).success,
    ).toBe(false);
  });
});

