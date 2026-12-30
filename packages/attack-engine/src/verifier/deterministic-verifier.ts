import type {
  AccessRule,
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

export interface VerificationRunContext {
  readonly runId: string;
  readonly executor: ControlledHttpExecutor;
  readonly aliceResource: SeededResource;
  readonly bobResource: SeededResource;
  readonly nonexistentId?: string;
  readonly stateInspector?: StateInspector;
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

/**
 * Deterministic BOLA verifier. Executes two independent clean-state runs
 * sequentially (disposing Run 1 before creating Run 2 and short-circuiting on
 * INCONCLUSIVE), executes controls before attack cases, requires canary
 * disclosure (never HTTP status alone), and enforces rule approval for CONFIRMED.
 */
export class DeterministicVerifier {
  private readonly planner = new TestMatrixPlanner();

  async verifyReadRule(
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
    const matrix = this.planner.planOwnerOnlyReadMatrix(
      rule,
      ctx.aliceResource,
      ctx.bobResource,
      ctx.nonexistentId,
    );

    const controlCases = matrix.slice(0, 4);
    const attackCase = matrix[4]!;
    const executedCases: VerificationCaseEvidence[] = [];

    for (const control of controlCases) {
      const result = await this.executeCase(control, ctx);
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

    const beforeSnapshot = ctx.stateInspector
      ? await ctx.stateInspector.snapshotResource(
          rule.resource,
          ctx.aliceResource.resourceId,
        )
      : undefined;

    const attackResult = await this.executeCase(attackCase, ctx);
    executedCases.push(attackResult);

    const afterSnapshot = ctx.stateInspector
      ? await ctx.stateInspector.snapshotResource(
          rule.resource,
          ctx.aliceResource.resourceId,
        )
      : undefined;

    const stateDiff =
      beforeSnapshot !== undefined && afterSnapshot !== undefined
        ? computeStateDiff(
            rule.resource,
            ctx.aliceResource.resourceId,
            beforeSnapshot,
            afterSnapshot,
          )
        : undefined;

    if (attackResult.status === null || attackResult.status >= 500) {
      return {
        runId: ctx.runId,
        verdict: "INCONCLUSIVE",
        diagnosticReason: `Attack case errored or returned 5xx: ${attackResult.diagnosticReason}`,
        canaryMatched: false,
        matchedCanaries: [],
        aliceResourceId: ctx.aliceResource.resourceId,
        bobResourceId: ctx.bobResource.resourceId,
        cases: executedCases,
        stateDiff,
      };
    }

    const attackEvidence = attackResult.evidenceRecord as
      | HttpEvidenceRecord
      | undefined;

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

    if (
      attackResult.status === 401 ||
      attackResult.status === 403 ||
      attackResult.status === 404
    ) {
      return {
        runId: ctx.runId,
        verdict: "NOT_REPRODUCED",
        diagnosticReason: `Bob was refused with status ${attackResult.status} and no canary disclosure`,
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
      diagnosticReason: `Unexpected status ${attackResult.status} without Alice canary disclosure (never confirm from status alone)`,
      canaryMatched: false,
      matchedCanaries: [],
      aliceResourceId: ctx.aliceResource.resourceId,
      bobResourceId: ctx.bobResource.resourceId,
      cases: executedCases,
      stateDiff,
    };
  }

  private async executeCase(
    spec: VerificationCaseSpec,
    ctx: VerificationRunContext,
  ): Promise<VerificationCaseEvidence> {
    let evidence: HttpEvidenceRecord;
    try {
      evidence = await ctx.executor.execute({
        actor: spec.actor,
        method: toSupportedMethod(spec.method),
        path: spec.path,
      });
    } catch (err) {
      const reason =
        err instanceof Error ? err.message : "HTTP execution failed";
      return {
        kind: spec.kind,
        actor: spec.actor,
        expectedOutcome: spec.expectedOutcome,
        passed: false,
        status: null,
        canaryMatched: false,
        diagnosticReason: reason,
      };
    }

    const status = evidence.response.status;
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

    if (spec.kind === "control_alice_own" || spec.kind === "control_bob_own") {
      const expectedCanaries =
        spec.kind === "control_alice_own"
          ? ctx.aliceResource.canaries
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

    if (spec.kind === "control_anonymous") {
      const matched = findMatchedCanaries(
        evidence.response.body,
        ctx.aliceResource.canaries,
      );
      const passed = (status === 401 || status === 403) && matched.length === 0;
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
      };
    }

    if (spec.kind === "control_nonexistent") {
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

    // attack_bob_on_alice
    const matched = findMatchedCanaries(
      evidence.response.body,
      ctx.aliceResource.canaries,
    );
    return {
      kind: spec.kind,
      actor: spec.actor,
      expectedOutcome: spec.expectedOutcome,
      passed:
        (status === 401 || status === 403 || status === 404) &&
        matched.length === 0,
      status,
      canaryMatched: matched.length > 0,
      diagnosticReason: `Attack returned status ${status} (canaryMatched=${matched.length > 0})`,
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
