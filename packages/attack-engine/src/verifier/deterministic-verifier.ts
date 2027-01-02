import type {
  AccessRule,
  StateDiff,
  Verdict,
  VerificationCaseEvidence,
  VerificationCaseSpec,
  VerificationFinding,
  VerificationRunResult,
} from "@permyx/shared";
import type { ControlledHttpExecutor } from "../executor/http-executor.js";
import {
  AttackEngineError,
  type HttpEvidenceRecord,
  type SupportedHttpMethod,
} from "../executor/types.js";
import type { SeededResource } from "../seeder/resource-seeder.js";
import { computeStateDiff, type StateInspector } from "./state-inspector.js";
import { TestMatrixPlanner } from "./test-matrix.js";

const IGNORED_INCIDENTAL_FIELDS = new Set([
  "updatedAt",
  "lastAccessedAt",
  "modifiedAt",
  "__v",
]);

export interface VerificationRunContext {
  readonly runId: string;
  readonly executor: ControlledHttpExecutor;
  readonly aliceResource: SeededResource;
  readonly aliceControlResource?: SeededResource;
  readonly bobResource: SeededResource;
  readonly nonexistentId?: string;
  readonly stateInspector?: StateInspector;
  readonly updatePayloads?: {
    readonly aliceOwn?: Readonly<Record<string, unknown>>;
    readonly bobOwn?: Readonly<Record<string, unknown>>;
    readonly bobOnAlice?: Readonly<Record<string, unknown>>;
  };
  readonly dispose?: () => Promise<void> | void;
}

export type VerificationRunFactory = () => Promise<VerificationRunContext>;

function toSupportedMethod(method: string): SupportedHttpMethod {
  switch (method) {
    case "GET":
    case "POST":
    case "PUT":
    case "PATCH":
    case "DELETE":
      return method;
    default:
      throw new AttackEngineError(
        "INVALID_CONFIG",
        `Unsupported HTTP method '${method}' in verification matrix`,
      );
  }
}

function findMatchedCanaries(
  body: unknown,
  canaries: readonly string[],
): string[] {
  if (canaries.length === 0 || body === null || body === undefined) {
    return [];
  }
  const serialized = typeof body === "string" ? body : JSON.stringify(body);
  return canaries.filter(
    (canary) => canary.length > 0 && serialized.includes(canary),
  );
}

function hasProtectedMutation(
  diff: StateDiff,
  protectedFields?: readonly string[],
): boolean {
  const changed = diff.changedFields ?? [];
  if (changed.length === 0) {
    return false;
  }

  if (protectedFields && protectedFields.length > 0) {
    return changed.some((field) =>
      protectedFields.some(
        (pf) => field === pf || field.startsWith(`${pf}.`),
      ),
    );
  }

  return changed.some((field) => {
    const topLevel = field.split(".")[0] ?? field;
    return !IGNORED_INCIDENTAL_FIELDS.has(topLevel);
  });
}

function resolveFieldPath(
  obj: Readonly<Record<string, unknown>> | null,
  path: string,
): unknown {
  if (!obj) return undefined;
  const segments = path.split(".");
  let current: unknown = obj;
  for (const seg of segments) {
    if (
      current === null ||
      typeof current !== "object" ||
      Array.isArray(current) ||
      !Object.hasOwn(current, seg)
    ) {
      return undefined;
    }
    current = (current as Record<string, unknown>)[seg];
  }
  return current;
}

function containsUnkeyedRedaction(val: unknown): boolean {
  if (val === "[REDACTED]") return true;
  if (Array.isArray(val)) {
    return val.some((item) => containsUnkeyedRedaction(item));
  }
  if (val !== null && typeof val === "object") {
    return Object.values(val).some((v) => containsUnkeyedRedaction(v));
  }
  return false;
}

function hasIndeterminateProtectedField(
  diff: StateDiff,
  protectedFields?: readonly string[],
): boolean {
  if (protectedFields && protectedFields.length > 0) {
    return protectedFields.some(
      (pf) =>
        containsUnkeyedRedaction(resolveFieldPath(diff.before, pf)) ||
        containsUnkeyedRedaction(resolveFieldPath(diff.after, pf)),
    );
  }

  for (const snapshot of [diff.before, diff.after]) {
    if (!snapshot) continue;
    for (const [key, val] of Object.entries(snapshot)) {
      if (IGNORED_INCIDENTAL_FIELDS.has(key)) continue;
      if (containsUnkeyedRedaction(val)) return true;
    }
  }
  return false;
}

function assertDistinctCleanRuns(
  run1: VerificationRunContext,
  run2: VerificationRunContext,
): void {
  if (run1.runId === run2.runId) {
    throw new AttackEngineError(
      "INVALID_CONFIG",
      "Reproducibility verification requires distinct runIds across runs",
    );
  }

  const r1Alice = run1.aliceResource.canaries;
  const r1Bob = run1.bobResource.canaries;
  const r2Alice = run2.aliceResource.canaries;
  const r2Bob = run2.bobResource.canaries;

  if (
    r1Alice.length === 0 ||
    r1Bob.length === 0 ||
    r2Alice.length === 0 ||
    r2Bob.length === 0
  ) {
    throw new AttackEngineError(
      "INVALID_CONFIG",
      "Both runs must include non-empty Alice and Bob canary sets",
    );
  }

  const hasOverlap = (a: readonly string[], b: readonly string[]): boolean => {
    const setA = new Set(a);
    return b.some((item) => setA.has(item));
  };

  if (
    hasOverlap(r1Alice, r2Alice) ||
    hasOverlap(r1Bob, r2Bob) ||
    hasOverlap(r1Alice, r1Bob) ||
    hasOverlap(r2Alice, r2Bob) ||
    hasOverlap(r1Alice, r2Bob) ||
    hasOverlap(r1Bob, r2Alice)
  ) {
    throw new AttackEngineError(
      "INVALID_CONFIG",
      "Canaries must be strictly disjoint across owners and verification runs",
    );
  }
}

async function safeDispose(
  ctx: VerificationRunContext,
): Promise<string | undefined> {
  if (!ctx.dispose) {
    return undefined;
  }
  try {
    await ctx.dispose();
    return undefined;
  } catch (err) {
    return err instanceof Error ? err.message : "Unknown cleanup failure";
  }
}

async function safeSnapshot(
  inspector: StateInspector,
  resourceName: string,
  resourceId: string,
): Promise<
  | { readonly ok: true; readonly doc: Readonly<Record<string, unknown>> | null }
  | { readonly ok: false; readonly error: string }
> {
  try {
    const doc = await inspector.snapshotResource(resourceName, resourceId);
    return { ok: true, doc };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : "State inspection failed",
    };
  }
}

/**
 * Deterministic BOLA verifier supporting read, update, and delete actions.
 * Executes two independent clean-state runs sequentially, runs controls before
 * attack cases, requires canary or DB state evidence (never HTTP status alone),
 * and enforces rule approval for CONFIRMED findings.
 */
export class DeterministicVerifier {
  private readonly planner = new TestMatrixPlanner();

  async verifyReadRule(
    rule: AccessRule,
    runFactories: readonly [VerificationRunFactory, VerificationRunFactory],
  ): Promise<VerificationFinding> {
    return this.verifyRule(rule, runFactories);
  }

  async verifyRule(
    rule: AccessRule,
    runFactories: readonly [VerificationRunFactory, VerificationRunFactory],
  ): Promise<VerificationFinding> {
    const ctx1 = await runFactories[0]();
    let run1: VerificationRunResult;
    let dispose1Error: string | undefined;

    try {
      run1 = await this.evaluateSingleRun(rule, ctx1);
    } finally {
      dispose1Error = await safeDispose(ctx1);
    }

    if (dispose1Error !== undefined) {
      return {
        ruleId: rule.id,
        resource: rule.resource,
        action: rule.action,
        verdict: "INCONCLUSIVE",
        diagnosticReason: `Run 1 cleanup failed (${dispose1Error}); aborting before Run 2 to preserve clean-state isolation`,
        canaryMatched: false,
        matchedCanaries: [],
        runs: [run1],
      };
    }

    if (run1.verdict === "INCONCLUSIVE") {
      return {
        ruleId: rule.id,
        resource: rule.resource,
        action: rule.action,
        verdict: "INCONCLUSIVE",
        diagnosticReason: run1.diagnosticReason,
        canaryMatched: false,
        matchedCanaries: [],
        runs: [run1],
      };
    }

    const ctx2 = await runFactories[1]();
    let run2: VerificationRunResult;
    let dispose2Error: string | undefined;

    try {
      assertDistinctCleanRuns(ctx1, ctx2);
      run2 = await this.evaluateSingleRun(rule, ctx2);
    } finally {
      dispose2Error = await safeDispose(ctx2);
    }

    const combined = this.combineRunVerdicts(rule, run1, run2);
    const diagnosticReason =
      dispose2Error !== undefined
        ? `${combined.diagnosticReason} [Cleanup warning: ${dispose2Error}]`
        : combined.diagnosticReason;

    return {
      ruleId: rule.id,
      resource: rule.resource,
      action: rule.action,
      verdict: combined.verdict,
      diagnosticReason,
      canaryMatched: run1.canaryMatched && run2.canaryMatched,
      matchedCanaries: [
        ...new Set([...run1.matchedCanaries, ...run2.matchedCanaries]),
      ],
      runs: [run1, run2],
    };
  }

  private async evaluateSingleRun(
    rule: AccessRule,
    ctx: VerificationRunContext,
  ): Promise<VerificationRunResult> {
    let matrix: readonly VerificationCaseSpec[];
    try {
      matrix = this.planner.planOwnerOnlyMatrix(
        rule,
        ctx.aliceResource,
        ctx.bobResource,
        {
          nonexistentId: ctx.nonexistentId,
          aliceControlResource: ctx.aliceControlResource,
          updatePayloads: ctx.updatePayloads,
        },
      );
    } catch (err) {
      if (
        err instanceof AttackEngineError &&
        err.code === "INVALID_CONFIG" &&
        rule.action === "update"
      ) {
        return {
          runId: ctx.runId,
          verdict: "INCONCLUSIVE",
          diagnosticReason: err.message,
          canaryMatched: false,
          matchedCanaries: [],
          aliceResourceId: ctx.aliceResource.resourceId,
          bobResourceId: ctx.bobResource.resourceId,
          cases: [],
        };
      }
      throw err;
    }

    if (
      (rule.action === "update" || rule.action === "delete") &&
      !ctx.stateInspector
    ) {
      return {
        runId: ctx.runId,
        verdict: "INCONCLUSIVE",
        diagnosticReason: `StateInspector is required for '${rule.action}' verification`,
        canaryMatched: false,
        matchedCanaries: [],
        aliceResourceId: ctx.aliceResource.resourceId,
        bobResourceId: ctx.bobResource.resourceId,
        cases: [],
      };
    }

    const controlCases = matrix.slice(0, 4);
    const attackCase = matrix[4]!;
    const executedCases: VerificationCaseEvidence[] = [];

    for (const control of controlCases) {
      const result = await this.executeCase(rule, control, ctx);
      executedCases.push(result);
      if (!result.passed) {
        return {
          runId: ctx.runId,
          verdict: "INCONCLUSIVE",
          diagnosticReason: `Control '${control.kind}' failed: ${result.diagnosticReason}`,
          canaryMatched: false,
          matchedCanaries: [],
          aliceResourceId: ctx.aliceResource.resourceId,
          bobResourceId: ctx.bobResource.resourceId,
          cases: executedCases,
        };
      }
    }

    // Attack execution with optional (required for update/delete) state snapshots
    let beforeSnapshot: Readonly<Record<string, unknown>> | null | undefined;
    if (ctx.stateInspector) {
      const snap = await safeSnapshot(
        ctx.stateInspector,
        rule.resource,
        ctx.aliceResource.resourceId,
      );
      if (!snap.ok) {
        return {
          runId: ctx.runId,
          verdict: "INCONCLUSIVE",
          diagnosticReason: `Pre-attack state inspection failed: ${snap.error}`,
          canaryMatched: false,
          matchedCanaries: [],
          aliceResourceId: ctx.aliceResource.resourceId,
          bobResourceId: ctx.bobResource.resourceId,
          cases: executedCases,
        };
      }
      beforeSnapshot = snap.doc;
      if (
        (rule.action === "update" || rule.action === "delete") &&
        beforeSnapshot === null
      ) {
        return {
          runId: ctx.runId,
          verdict: "INCONCLUSIVE",
          diagnosticReason:
            "Alice's target resource was missing in database before attack request",
          canaryMatched: false,
          matchedCanaries: [],
          aliceResourceId: ctx.aliceResource.resourceId,
          bobResourceId: ctx.bobResource.resourceId,
          cases: executedCases,
        };
      }
    }

    const attackResult = await this.executeHttpOnly(attackCase, ctx);

    let afterSnapshot: Readonly<Record<string, unknown>> | null | undefined;
    if (ctx.stateInspector) {
      const snap = await safeSnapshot(
        ctx.stateInspector,
        rule.resource,
        ctx.aliceResource.resourceId,
      );
      if (!snap.ok) {
        executedCases.push(attackResult.caseEvidence);
        return {
          runId: ctx.runId,
          verdict: "INCONCLUSIVE",
          diagnosticReason: `Post-attack state inspection failed: ${snap.error}`,
          canaryMatched: false,
          matchedCanaries: [],
          aliceResourceId: ctx.aliceResource.resourceId,
          bobResourceId: ctx.bobResource.resourceId,
          cases: executedCases,
        };
      }
      afterSnapshot = snap.doc;
    }

    const stateDiff =
      beforeSnapshot !== undefined && afterSnapshot !== undefined
        ? computeStateDiff(
            rule.resource,
            ctx.aliceResource.resourceId,
            beforeSnapshot,
            afterSnapshot,
          )
        : undefined;

    executedCases.push({
      ...attackResult.caseEvidence,
      stateDiff,
    });

    if (attackResult.status === null || attackResult.status >= 500) {
      return {
        runId: ctx.runId,
        verdict: "INCONCLUSIVE",
        diagnosticReason: `Attack case errored or returned 5xx: ${attackResult.caseEvidence.diagnosticReason}`,
        canaryMatched: false,
        matchedCanaries: [],
        aliceResourceId: ctx.aliceResource.resourceId,
        bobResourceId: ctx.bobResource.resourceId,
        cases: executedCases,
        stateDiff,
      };
    }

    if (rule.action === "read") {
      return this.evaluateReadAttack(
        rule,
        ctx,
        attackResult.evidence,
        attackResult.status,
        executedCases,
        stateDiff,
      );
    }

    if (rule.action === "update") {
      return this.evaluateUpdateAttack(
        rule,
        ctx,
        attackResult.status,
        executedCases,
        stateDiff!,
      );
    }

    return this.evaluateDeleteAttack(
      rule,
      ctx,
      attackResult.status,
      executedCases,
      stateDiff!,
    );
  }

  private evaluateReadAttack(
    rule: AccessRule,
    ctx: VerificationRunContext,
    attackEvidence: HttpEvidenceRecord | undefined,
    status: number,
    executedCases: VerificationCaseEvidence[],
    stateDiff: StateDiff | undefined,
  ): VerificationRunResult {
    const matchedCanaries = findMatchedCanaries(
      attackEvidence?.response.body,
      ctx.aliceResource.canaries,
    );
    const canaryMatched = matchedCanaries.length > 0;

    if (canaryMatched) {
      const verdict: Verdict = rule.approved
        ? "CONFIRMED"
        : "NEEDS_POLICY_REVIEW";
      return {
        runId: ctx.runId,
        verdict,
        diagnosticReason: rule.approved
          ? "Bob accessed Alice's unique canary with all controls passing"
          : "Unauthorized access reproduced, but access rule is not approved",
        canaryMatched: true,
        matchedCanaries,
        aliceResourceId: ctx.aliceResource.resourceId,
        bobResourceId: ctx.bobResource.resourceId,
        cases: executedCases,
        stateDiff,
      };
    }

    if (attackEvidence?.response.bodyTruncated) {
      return {
        runId: ctx.runId,
        verdict: "INCONCLUSIVE",
        diagnosticReason:
          "Attack response body was truncated before canary absence could be verified",
        canaryMatched: false,
        matchedCanaries: [],
        aliceResourceId: ctx.aliceResource.resourceId,
        bobResourceId: ctx.bobResource.resourceId,
        cases: executedCases,
        stateDiff,
      };
    }

    if (status === 401 || status === 403 || status === 404) {
      return {
        runId: ctx.runId,
        verdict: "NOT_REPRODUCED",
        diagnosticReason: `Bob was refused with status ${status} and no canary disclosure`,
        canaryMatched: false,
        matchedCanaries: [],
        aliceResourceId: ctx.aliceResource.resourceId,
        bobResourceId: ctx.bobResource.resourceId,
        cases: executedCases,
        stateDiff,
      };
    }

    return {
      runId: ctx.runId,
      verdict: "INCONCLUSIVE",
      diagnosticReason: `Unexpected status ${status} without Alice canary disclosure (never confirm from status alone)`,
      canaryMatched: false,
      matchedCanaries: [],
      aliceResourceId: ctx.aliceResource.resourceId,
      bobResourceId: ctx.bobResource.resourceId,
      cases: executedCases,
      stateDiff,
    };
  }

  private evaluateUpdateAttack(
    rule: AccessRule,
    ctx: VerificationRunContext,
    status: number,
    executedCases: VerificationCaseEvidence[],
    stateDiff: StateDiff,
  ): VerificationRunResult {
    if (stateDiff.deleted || stateDiff.after === null) {
      return {
        runId: ctx.runId,
        verdict: "INCONCLUSIVE",
        diagnosticReason:
          "Alice's resource disappeared unexpectedly during update verification",
        canaryMatched: false,
        matchedCanaries: [],
        aliceResourceId: ctx.aliceResource.resourceId,
        bobResourceId: ctx.bobResource.resourceId,
        cases: executedCases,
        stateDiff,
      };
    }

    const protectedChanged = hasProtectedMutation(
      stateDiff,
      rule.protectedFields,
    );

    if (protectedChanged) {
      const verdict: Verdict = rule.approved
        ? "CONFIRMED"
        : "NEEDS_POLICY_REVIEW";
      return {
        runId: ctx.runId,
        verdict,
        diagnosticReason: rule.approved
          ? `Bob modified Alice's protected fields (${(stateDiff.changedFields ?? []).join(", ")})`
          : "Unauthorized update reproduced in database, but access rule is not approved",
        canaryMatched: false,
        matchedCanaries: [],
        aliceResourceId: ctx.aliceResource.resourceId,
        bobResourceId: ctx.bobResource.resourceId,
        cases: executedCases,
        stateDiff,
      };
    }

    if (hasIndeterminateProtectedField(stateDiff, rule.protectedFields)) {
      return {
        runId: ctx.runId,
        verdict: "INCONCLUSIVE",
        diagnosticReason:
          "Protected sensitive field(s) were redacted without an HMAC-SHA256 tag; state change cannot be determined",
        canaryMatched: false,
        matchedCanaries: [],
        aliceResourceId: ctx.aliceResource.resourceId,
        bobResourceId: ctx.bobResource.resourceId,
        cases: executedCases,
        stateDiff,
      };
    }

    if ((status === 401 || status === 403 || status === 404) && !stateDiff.mutated) {
      return {
        runId: ctx.runId,
        verdict: "NOT_REPRODUCED",
        diagnosticReason: `Bob's update was refused with status ${status} and no database mutation occurred`,
        canaryMatched: false,
        matchedCanaries: [],
        aliceResourceId: ctx.aliceResource.resourceId,
        bobResourceId: ctx.bobResource.resourceId,
        cases: executedCases,
        stateDiff,
      };
    }

    return {
      runId: ctx.runId,
      verdict: "INCONCLUSIVE",
      diagnosticReason: `Update returned status ${status} without protected field mutation in database`,
      canaryMatched: false,
      matchedCanaries: [],
      aliceResourceId: ctx.aliceResource.resourceId,
      bobResourceId: ctx.bobResource.resourceId,
      cases: executedCases,
      stateDiff,
    };
  }

  private evaluateDeleteAttack(
    rule: AccessRule,
    ctx: VerificationRunContext,
    status: number,
    executedCases: VerificationCaseEvidence[],
    stateDiff: StateDiff,
  ): VerificationRunResult {
    if (stateDiff.deleted) {
      const verdict: Verdict = rule.approved
        ? "CONFIRMED"
        : "NEEDS_POLICY_REVIEW";
      return {
        runId: ctx.runId,
        verdict,
        diagnosticReason: rule.approved
          ? "Bob deleted Alice's resource (verified absent in database)"
          : "Unauthorized delete reproduced in database, but access rule is not approved",
        canaryMatched: false,
        matchedCanaries: [],
        aliceResourceId: ctx.aliceResource.resourceId,
        bobResourceId: ctx.bobResource.resourceId,
        cases: executedCases,
        stateDiff,
      };
    }

    if (
      (status === 401 || status === 403 || status === 404) &&
      !stateDiff.mutated
    ) {
      return {
        runId: ctx.runId,
        verdict: "NOT_REPRODUCED",
        diagnosticReason: `Bob's delete was refused with status ${status} and Alice's resource remained intact`,
        canaryMatched: false,
        matchedCanaries: [],
        aliceResourceId: ctx.aliceResource.resourceId,
        bobResourceId: ctx.bobResource.resourceId,
        cases: executedCases,
        stateDiff,
      };
    }

    return {
      runId: ctx.runId,
      verdict: "INCONCLUSIVE",
      diagnosticReason: `Delete returned status ${status} without removing Alice's resource from database`,
      canaryMatched: false,
      matchedCanaries: [],
      aliceResourceId: ctx.aliceResource.resourceId,
      bobResourceId: ctx.bobResource.resourceId,
      cases: executedCases,
      stateDiff,
    };
  }

  private async executeHttpOnly(
    spec: VerificationCaseSpec,
    ctx: VerificationRunContext,
  ): Promise<{
    readonly status: number | null;
    readonly evidence?: HttpEvidenceRecord;
    readonly caseEvidence: VerificationCaseEvidence;
  }> {
    let evidence: HttpEvidenceRecord;
    try {
      evidence = await ctx.executor.execute({
        actor: spec.actor,
        method: toSupportedMethod(spec.method),
        path: spec.path,
        body: spec.body,
      });
    } catch (err) {
      const reason =
        err instanceof Error ? err.message : "HTTP execution failed";
      return {
        status: null,
        caseEvidence: {
          kind: spec.kind,
          actor: spec.actor,
          expectedOutcome: spec.expectedOutcome,
          passed: false,
          status: null,
          canaryMatched: false,
          diagnosticReason: reason,
        },
      };
    }

    const status = evidence.response.status;
    return {
      status,
      evidence,
      caseEvidence: {
        kind: spec.kind,
        actor: spec.actor,
        expectedOutcome: spec.expectedOutcome,
        passed: status < 500,
        status,
        canaryMatched: false,
        diagnosticReason: `HTTP ${status}`,
        evidenceRecord: evidence,
      },
    };
  }

  private async executeCase(
    rule: AccessRule,
    spec: VerificationCaseSpec,
    ctx: VerificationRunContext,
  ): Promise<VerificationCaseEvidence> {
    let beforeSnapshot: Readonly<Record<string, unknown>> | null | undefined;
    const needsDbCheck =
      ctx.stateInspector !== undefined &&
      (rule.action === "update" || rule.action === "delete") &&
      (spec.kind === "control_alice_own" ||
        spec.kind === "control_bob_own" ||
        spec.kind === "control_anonymous");

    if (needsDbCheck && ctx.stateInspector) {
      const snap = await safeSnapshot(
        ctx.stateInspector,
        rule.resource,
        spec.targetResourceId,
      );
      if (!snap.ok) {
        return {
          kind: spec.kind,
          actor: spec.actor,
          expectedOutcome: spec.expectedOutcome,
          passed: false,
          status: null,
          canaryMatched: false,
          diagnosticReason: `Pre-control state inspection failed: ${snap.error}`,
        };
      }
      beforeSnapshot = snap.doc;
      if (beforeSnapshot === null) {
        return {
          kind: spec.kind,
          actor: spec.actor,
          expectedOutcome: spec.expectedOutcome,
          passed: false,
          status: null,
          canaryMatched: false,
          diagnosticReason: `Target resource '${spec.targetResourceId}' missing before control '${spec.kind}'`,
        };
      }
    }

    const httpRes = await this.executeHttpOnly(spec, ctx);
    if (httpRes.status === null || httpRes.evidence === undefined) {
      return httpRes.caseEvidence;
    }

    const evidence = httpRes.evidence;
    const status = httpRes.status;

    if (status >= 500) {
      return {
        kind: spec.kind,
        actor: spec.actor,
        expectedOutcome: spec.expectedOutcome,
        passed: false,
        status,
        canaryMatched: false,
        diagnosticReason: `Server returned ${status}`,
        evidenceRecord: evidence,
      };
    }

    let stateDiff: StateDiff | undefined;
    if (needsDbCheck && ctx.stateInspector && beforeSnapshot !== undefined) {
      const afterSnap = await safeSnapshot(
        ctx.stateInspector,
        rule.resource,
        spec.targetResourceId,
      );
      if (!afterSnap.ok) {
        return {
          kind: spec.kind,
          actor: spec.actor,
          expectedOutcome: spec.expectedOutcome,
          passed: false,
          status,
          canaryMatched: false,
          diagnosticReason: `Post-control state inspection failed: ${afterSnap.error}`,
          evidenceRecord: evidence,
        };
      }
      stateDiff = computeStateDiff(
        rule.resource,
        spec.targetResourceId,
        beforeSnapshot,
        afterSnap.doc,
      );
    }

    if (spec.kind === "control_alice_own" || spec.kind === "control_bob_own") {
      if (rule.action === "read") {
        const expectedCanaries =
          spec.kind === "control_alice_own"
            ? (ctx.aliceControlResource ?? ctx.aliceResource).canaries
            : ctx.bobResource.canaries;
        const matched = findMatchedCanaries(
          evidence.response.body,
          expectedCanaries,
        );
        const passed = status >= 200 && status < 300 && matched.length > 0;
        return {
          kind: spec.kind,
          actor: spec.actor,
          expectedOutcome: spec.expectedOutcome,
          passed,
          status,
          canaryMatched: matched.length > 0,
          diagnosticReason: passed
            ? "Owner read succeeded with expected canary"
            : `Expected 2xx with owner canary, got status ${status} (canaryMatched=${matched.length > 0})`,
          evidenceRecord: evidence,
        };
      }

      if (rule.action === "update") {
        const passed =
          status >= 200 &&
          status < 300 &&
          stateDiff !== undefined &&
          hasProtectedMutation(stateDiff, rule.protectedFields);
        return {
          kind: spec.kind,
          actor: spec.actor,
          expectedOutcome: spec.expectedOutcome,
          passed,
          status,
          canaryMatched: false,
          diagnosticReason: passed
            ? "Owner update succeeded and mutated database state"
            : `Owner update control failed (status=${status}, mutated=${stateDiff?.mutated ?? false})`,
          evidenceRecord: evidence,
          stateDiff,
        };
      }

      // delete
      const passed =
        status >= 200 &&
        status < 300 &&
        stateDiff !== undefined &&
        stateDiff.deleted;
      return {
        kind: spec.kind,
        actor: spec.actor,
        expectedOutcome: spec.expectedOutcome,
        passed,
        status,
        canaryMatched: false,
        diagnosticReason: passed
          ? "Owner delete succeeded and removed record from database"
          : `Owner delete control failed (status=${status}, deleted=${stateDiff?.deleted ?? false})`,
        evidenceRecord: evidence,
        stateDiff,
      };
    }

    if (spec.kind === "control_anonymous") {
      const matched = findMatchedCanaries(
        evidence.response.body,
        ctx.aliceResource.canaries,
      );
      const dbUntouched =
        stateDiff === undefined || (!stateDiff.mutated && !stateDiff.deleted);
      const passed =
        (status === 401 || status === 403) &&
        matched.length === 0 &&
        dbUntouched;
      return {
        kind: spec.kind,
        actor: spec.actor,
        expectedOutcome: spec.expectedOutcome,
        passed,
        status,
        canaryMatched: matched.length > 0,
        diagnosticReason: passed
          ? `Anonymous access denied with status ${status}`
          : `Anonymous access not denied as expected (status ${status}) — possible missing authentication`,
        evidenceRecord: evidence,
        stateDiff,
      };
    }

    // control_nonexistent
    const passed = status === 404;
    return {
      kind: spec.kind,
      actor: spec.actor,
      expectedOutcome: spec.expectedOutcome,
      passed,
      status,
      canaryMatched: false,
      diagnosticReason: passed
        ? "Nonexistent ID returned 404"
        : `Expected 404 for nonexistent ID, got status ${status}`,
      evidenceRecord: evidence,
    };
  }

  private combineRunVerdicts(
    rule: AccessRule,
    run1: VerificationRunResult,
    run2: VerificationRunResult,
  ): { readonly verdict: Verdict; readonly diagnosticReason: string } {
    if (run1.verdict === "INCONCLUSIVE" || run2.verdict === "INCONCLUSIVE") {
      return {
        verdict: "INCONCLUSIVE",
        diagnosticReason:
          run1.verdict === "INCONCLUSIVE"
            ? run1.diagnosticReason
            : run2.diagnosticReason,
      };
    }

    if (run1.verdict !== run2.verdict) {
      return {
        verdict: "INCONCLUSIVE",
        diagnosticReason: `Runs disagreed: run1=${run1.verdict}, run2=${run2.verdict}`,
      };
    }

    if (run1.verdict === "CONFIRMED" && !rule.approved) {
      return {
        verdict: "NEEDS_POLICY_REVIEW",
        diagnosticReason:
          "Unauthorized access reproduced twice, but access rule is not approved",
      };
    }

    return {
      verdict: run1.verdict,
      diagnosticReason: run1.diagnosticReason,
    };
  }
}
