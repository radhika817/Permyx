import { z } from "zod";
import { httpMethodSchema, relativePathSchema } from "../config/schema.js";

export const VERDICTS = [
  "CONFIRMED",
  "NEEDS_POLICY_REVIEW",
  "NOT_REPRODUCED",
  "INCONCLUSIVE",
] as const;

export type Verdict = (typeof VERDICTS)[number];

export const accessRuleActionSchema = z.enum([
  "read",
  "create",
  "update",
  "delete",
]);

export type AccessRuleAction = z.infer<typeof accessRuleActionSchema>;

export const allowedRelationshipSchema = z.enum([
  "owner",
  "collaborator",
  "same_org",
  "public",
]);

export type AllowedRelationship = z.infer<typeof allowedRelationshipSchema>;

export const sourceEvidenceSchema = z
  .object({
    file: z.string().trim().min(1, "Source evidence file must not be empty"),
    line: z.number().int().min(1, "Source evidence line must be >= 1"),
  })
  .strict();

export const accessRuleSchema = z
  .object({
    id: z.string().trim().min(1, "Access rule id must not be empty"),
    resource: z.string().trim().min(1, "Resource name must not be empty"),
    action: accessRuleActionSchema,
    method: httpMethodSchema,
    pathTemplate: relativePathSchema,
    allowedRelationship: allowedRelationshipSchema,
    approved: z.boolean(),
    approvedBy: z.string().trim().min(1).optional(),
    protectedFields: z.array(z.string().trim().min(1)).min(1).optional(),
    sourceEvidence: sourceEvidenceSchema.optional(),
  })
  .strict();

export type AccessRule = z.infer<typeof accessRuleSchema>;
export type SourceEvidence = z.infer<typeof sourceEvidenceSchema>;

export interface StateDiff {
  readonly resourceName: string;
  readonly resourceId: string;
  readonly before: Readonly<Record<string, unknown>> | null;
  readonly after: Readonly<Record<string, unknown>> | null;
  readonly mutated: boolean;
  readonly deleted: boolean;
  readonly changedFields?: readonly string[];
}

export type VerificationCaseKind =
  | "control_alice_own"
  | "control_bob_own"
  | "control_anonymous"
  | "control_nonexistent"
  | "attack_bob_on_alice";

export interface VerificationCaseSpec {
  readonly kind: VerificationCaseKind;
  readonly actor: "alice" | "bob" | "anonymous";
  readonly method: z.infer<typeof httpMethodSchema>;
  readonly path: string;
  readonly targetResourceId: string;
  readonly expectedOutcome: "success" | "denied" | "not_found";
  readonly body?: unknown;
}

export interface VerificationCaseEvidence {
  readonly kind: VerificationCaseKind;
  readonly actor: "alice" | "bob" | "anonymous";
  readonly expectedOutcome: "success" | "denied" | "not_found";
  readonly passed: boolean;
  readonly status: number | null;
  readonly canaryMatched: boolean;
  readonly diagnosticReason: string;
  readonly evidenceRecord?: unknown;
  readonly stateDiff?: StateDiff;
}

export interface VerificationRunResult {
  readonly runId: string;
  readonly verdict: Verdict;
  readonly diagnosticReason: string;
  readonly canaryMatched: boolean;
  readonly matchedCanaries: readonly string[];
  readonly aliceResourceId: string;
  readonly bobResourceId: string;
  readonly cases: readonly VerificationCaseEvidence[];
  readonly stateDiff?: StateDiff;
}

export interface VerificationFinding {
  readonly ruleId: string;
  readonly resource: string;
  readonly action: AccessRuleAction;
  readonly verdict: Verdict;
  readonly diagnosticReason: string;
  readonly canaryMatched: boolean;
  readonly matchedCanaries: readonly string[];
  readonly runs: readonly VerificationRunResult[];
}

