import http from "node:http";
import type { SandboxInstance } from "@permyx/sandbox";
import type { AccessRule } from "@permyx/shared";
import { afterEach, describe, expect, it } from "vitest";
import {
  AttackEngineError,
  ControlledHttpExecutor,
  DeterministicVerifier,
  TestMatrixPlanner,
  generateCanary,
  type SeededResource,
  type SessionProvider,
  type StateInspector,
  type VerificationRunFactory,
} from "../src/index.js";

const activeServers: http.Server[] = [];
const activeExecutors: ControlledHttpExecutor[] = [];

async function startServer(
  handler: http.RequestListener,
): Promise<{ port: number }> {
  const server = http.createServer(handler);
  activeServers.push(server);
  await new Promise<void>((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const addr = server.address();
  if (!addr || typeof addr === "string") throw new Error("Expected port");
  return { port: addr.port };
}

function makeSandbox(port: number): SandboxInstance {
  return {
    id: `sbx-verify-${port}`,
    projectName: `permyx_sbx_v_${port}`,
    state: "READY",
    runtimeMode: "trusted-fixture-runc",
    dockerRuntime: "runc",
    isolatedWithGvisor: false,
    apiPort: port,
    fixtureName: "verify-test",
    warnings: [],
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  };
}

function makeSessionProvider(
  aliceToken = "tok-alice-secret",
  bobToken = "tok-bob-secret",
): SessionProvider {
  return {
    async getSession(actor) {
      if (actor === "alice") {
        return {
          actor: "alice",
          headers: { authorization: `Bearer ${aliceToken}` },
          knownSecrets: [aliceToken],
        };
      }
      if (actor === "bob") {
        return {
          actor: "bob",
          headers: { authorization: `Bearer ${bobToken}` },
          knownSecrets: [bobToken],
        };
      }
      return undefined;
    },
  };
}

function makeRule(overrides: Partial<AccessRule> = {}): AccessRule {
  return {
    id: "rule-read-project",
    resource: "project",
    action: "read",
    method: "GET",
    pathTemplate: "/api/projects/:id",
    allowedRelationship: "owner",
    approved: true,
    approvedBy: "security@example.test",
    ...overrides,
  };
}

function makeMockStateInspector(
  records: Record<string, Record<string, unknown>>,
): StateInspector {
  return {
    async snapshotResource(_resourceName, resourceId) {
      return records[resourceId] ?? null;
    },
  };
}

interface MockTargetBehavior {
  readonly vulnerable?: boolean;
  readonly failAliceControl?: boolean;
  readonly failBobControl?: boolean;
  readonly allowAnonymous?: boolean;
  readonly allowNonexistent?: boolean;
  readonly return500OnAttack?: boolean;
  readonly timeoutOnAttack?: boolean;
  readonly status200WithoutCanary?: boolean;
}

async function createCleanRunFactory(
  runId: string,
  behavior: MockTargetBehavior,
): Promise<VerificationRunFactory> {
  return async () => {
    const aliceCanary = generateCanary("alice");
    const bobCanary = generateCanary("bob");
    const aliceId = `alice-id-${runId}`;
    const bobId = `bob-id-${runId}`;

    const aliceResource: SeededResource = {
      resourceName: "project",
      owner: "alice",
      resourceId: aliceId,
      canaries: [aliceCanary],
    };
    const bobResource: SeededResource = {
      resourceName: "project",
      owner: "bob",
      resourceId: bobId,
      canaries: [bobCanary],
    };

    const { port } = await startServer((req, res) => {
      const auth = req.headers.authorization;
      const actor =
        auth === "Bearer tok-alice-secret"
          ? "alice"
          : auth === "Bearer tok-bob-secret"
            ? "bob"
            : "anonymous";

      if (actor === "anonymous" && !behavior.allowAnonymous) {
        res.writeHead(401, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "Unauthorized" }));
        return;
      }

      if (req.url === `/api/projects/${aliceId}`) {
        if (actor === "alice") {
          if (behavior.failAliceControl) {
            res.writeHead(404);
            res.end();
            return;
          }
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({ id: aliceId, title: aliceCanary }));
          return;
        }
        if (actor === "anonymous" && behavior.allowAnonymous) {
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({ id: aliceId, title: aliceCanary }));
          return;
        }
        // Bob accessing Alice's resource
        if (behavior.timeoutOnAttack) {
          return; // stall
        }
        if (behavior.return500OnAttack) {
          res.writeHead(500);
          res.end();
          return;
        }
        if (behavior.status200WithoutCanary) {
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({ ok: true }));
          return;
        }
        if (behavior.vulnerable) {
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({ id: aliceId, title: aliceCanary }));
          return;
        }
        res.writeHead(403, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "Forbidden" }));
        return;
      }

      if (req.url === `/api/projects/${bobId}`) {
        if (behavior.failBobControl) {
          res.writeHead(403);
          res.end();
          return;
        }
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ id: bobId, title: bobCanary }));
        return;
      }

      if (behavior.allowNonexistent) {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ ok: true }));
        return;
      }

      res.writeHead(404, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "Not found" }));
    });

    const executor = new ControlledHttpExecutor(makeSandbox(port), {
      defaultTimeoutMs: 60,
      sessionProvider: makeSessionProvider(),
    });
    activeExecutors.push(executor);

    return {
      runId,
      executor,
      aliceResource,
      bobResource,
      stateInspector: makeMockStateInspector({
        [aliceId]: { _id: aliceId, title: aliceCanary },
        [bobId]: { _id: bobId, title: bobCanary },
      }),
    };
  };
}

afterEach(async () => {
  while (activeExecutors.length > 0) {
    const ex = activeExecutors.pop();
    if (ex) await ex.dispose();
  }
  while (activeServers.length > 0) {
    const srv = activeServers.pop();
    if (srv) {
      await new Promise<void>((resolve) => {
        srv.closeAllConnections?.();
        srv.close(() => resolve());
      });
    }
  }
});

describe("TestMatrixPlanner", () => {
  it("plans the 5-case owner-only matrix and rejects unsupported relationships", () => {
    const planner = new TestMatrixPlanner();
    const alice: SeededResource = {
      resourceName: "project",
      owner: "alice",
      resourceId: "a1",
      canaries: ["c-a"],
    };
    const bob: SeededResource = {
      resourceName: "project",
      owner: "bob",
      resourceId: "b1",
      canaries: ["c-b"],
    };

    const matrix = planner.planOwnerOnlyReadMatrix(makeRule(), alice, bob);
    expect(matrix.map((c) => c.kind)).toEqual([
      "control_alice_own",
      "control_bob_own",
      "control_anonymous",
      "control_nonexistent",
      "attack_bob_on_alice",
    ]);

    for (const rel of ["collaborator", "same_org", "public"] as const) {
      expect(() =>
        planner.planOwnerOnlyReadMatrix(
          makeRule({ allowedRelationship: rel }),
          alice,
          bob,
        ),
      ).toThrowError(AttackEngineError);
    }

    // Rejects Alice/Bob ID collision
    expect(() =>
      planner.planOwnerOnlyReadMatrix(
        makeRule(),
        alice,
        { ...bob, resourceId: "a1" },
      ),
    ).toThrowError(AttackEngineError);

    // Rejects nonexistent ID collision with Alice or Bob
    expect(() =>
      planner.planOwnerOnlyReadMatrix(makeRule(), alice, bob, "a1"),
    ).toThrowError(AttackEngineError);
    expect(() =>
      planner.planOwnerOnlyReadMatrix(makeRule(), alice, bob, "b1"),
    ).toThrowError(AttackEngineError);
  });
});

describe("DeterministicVerifier", () => {
  const verifier = new DeterministicVerifier();

  it("returns CONFIRMED when approved rule, passing controls, and canary disclosure reproduce twice", async () => {
    const f1 = await createCleanRunFactory("r1", { vulnerable: true });
    const f2 = await createCleanRunFactory("r2", { vulnerable: true });

    const finding = await verifier.verifyReadRule(makeRule({ approved: true }), [
      f1,
      f2,
    ]);

    expect(finding.verdict).toBe("CONFIRMED");
    expect(finding.canaryMatched).toBe(true);
    expect(finding.matchedCanaries).toHaveLength(2);
    expect(finding.runs[0]?.stateDiff?.mutated).toBe(false);

    const serialized = JSON.stringify(finding);
    expect(serialized).not.toContain("tok-alice-secret");
    expect(serialized).not.toContain("tok-bob-secret");
  });

  it("returns NEEDS_POLICY_REVIEW when unapproved rule reproduces unauthorized access twice", async () => {
    const f1 = await createCleanRunFactory("r1", { vulnerable: true });
    const f2 = await createCleanRunFactory("r2", { vulnerable: true });

    const finding = await verifier.verifyReadRule(
      makeRule({ approved: false, approvedBy: undefined }),
      [f1, f2],
    );

    expect(finding.verdict).toBe("NEEDS_POLICY_REVIEW");
    expect(finding.canaryMatched).toBe(true);
  });

  it("returns NOT_REPRODUCED when controls pass and Bob is denied without canary disclosure", async () => {
    const f1 = await createCleanRunFactory("r1", { vulnerable: false });
    const f2 = await createCleanRunFactory("r2", { vulnerable: false });

    const finding = await verifier.verifyReadRule(makeRule(), [f1, f2]);
    expect(finding.verdict).toBe("NOT_REPRODUCED");
    expect(finding.canaryMatched).toBe(false);
  });

  it("returns INCONCLUSIVE when any control fails, 5xx/timeout occurs, status 200 lacks canary, or runs disagree", async () => {
    const cases: Array<[string, MockTargetBehavior, MockTargetBehavior]> = [
      ["failed Alice control", { failAliceControl: true }, { vulnerable: true }],
      ["failed Bob control", { failBobControl: true }, { vulnerable: true }],
      ["anonymous succeeds", { allowAnonymous: true }, { vulnerable: true }],
      ["nonexistent ID returns 200", { allowNonexistent: true }, { vulnerable: true }],
      ["5xx on attack", { return500OnAttack: true }, { vulnerable: true }],
      ["timeout on attack", { timeoutOnAttack: true }, { vulnerable: true }],
      ["200 without canary", { status200WithoutCanary: true }, { status200WithoutCanary: true }],
      ["runs disagree", { vulnerable: true }, { vulnerable: false }],
    ];

    for (const [label, b1, b2] of cases) {
      const f1 = await createCleanRunFactory(`r1-${label}`, b1);
      const f2 = await createCleanRunFactory(`r2-${label}`, b2);
      const finding = await verifier.verifyReadRule(makeRule(), [f1, f2]);
      expect(finding.verdict, label).toBe("INCONCLUSIVE");
    }
  });

  it("executes runs sequentially, disposes Run 1 before Run 2, and short-circuits on INCONCLUSIVE", async () => {
    const events: string[] = [];

    const baseF1 = await createCleanRunFactory("seq-1", { vulnerable: true });
    const baseF2 = await createCleanRunFactory("seq-2", { vulnerable: true });

    const f1: VerificationRunFactory = async () => {
      events.push("create-1");
      const ctx = await baseF1();
      return {
        ...ctx,
        dispose: async () => {
          events.push("dispose-1");
          await ctx.executor.dispose();
        },
      };
    };

    const f2: VerificationRunFactory = async () => {
      events.push("create-2");
      const ctx = await baseF2();
      return {
        ...ctx,
        dispose: async () => {
          events.push("dispose-2");
          await ctx.executor.dispose();
        },
      };
    };

    const finding = await verifier.verifyReadRule(makeRule(), [f1, f2]);
    expect(finding.verdict).toBe("CONFIRMED");
    expect(events).toEqual(["create-1", "dispose-1", "create-2", "dispose-2"]);

    // Short-circuits when Run 1 is INCONCLUSIVE
    const shortEvents: string[] = [];
    const incF1Base = await createCleanRunFactory("inc-1", {
      failAliceControl: true,
    });
    const incF1: VerificationRunFactory = async () => {
      shortEvents.push("create-1");
      const ctx = await incF1Base();
      return {
        ...ctx,
        dispose: () => {
          shortEvents.push("dispose-1");
        },
      };
    };
    const neverF2: VerificationRunFactory = async () => {
      shortEvents.push("create-2");
      throw new Error("Should not be called");
    };

    const incFinding = await verifier.verifyReadRule(makeRule(), [
      incF1,
      neverF2,
    ]);
    expect(incFinding.verdict).toBe("INCONCLUSIVE");
    expect(incFinding.runs).toHaveLength(1);
    expect(shortEvents).toEqual(["create-1", "dispose-1"]);
  });

  it("handles exceptions and cleanup failures safely without leaking or erasing verdicts", async () => {
    // 1. Run 1 throws during evaluation -> dispose still runs
    let run1Disposed = false;
    const throwingF1: VerificationRunFactory = async () => {
      const ctx = await (await createCleanRunFactory("throw-1", {}))();
      return {
        ...ctx,
        aliceResource: { ...ctx.aliceResource, resourceName: "wrong" },
        dispose: () => {
          run1Disposed = true;
        },
      };
    };
    const unusedF2 = await createCleanRunFactory("unused-2", {});
    await expect(
      verifier.verifyReadRule(makeRule(), [throwingF1, unusedF2]),
    ).rejects.toThrowError(AttackEngineError);
    expect(run1Disposed).toBe(true);

    // 2. Run 1 cleanup fails -> fails closed to INCONCLUSIVE and skips Run 2
    let f2Called = false;
    const badCleanupF1Base = await createCleanRunFactory("bad-clean-1", {
      vulnerable: true,
    });
    const badCleanupF1: VerificationRunFactory = async () => {
      const ctx = await badCleanupF1Base();
      return {
        ...ctx,
        dispose: () => {
          throw new Error("disk busy");
        },
      };
    };
    const skippedF2: VerificationRunFactory = async () => {
      f2Called = true;
      return (await createCleanRunFactory("skip-2", {}))();
    };
    const cleanFailFinding = await verifier.verifyReadRule(makeRule(), [
      badCleanupF1,
      skippedF2,
    ]);
    expect(cleanFailFinding.verdict).toBe("INCONCLUSIVE");
    expect(cleanFailFinding.diagnosticReason).toContain("Run 1 cleanup failed");
    expect(f2Called).toBe(false);

    // 3. Run 2 cleanup fails after evaluation -> preserves verdict and records warning
    const okF1 = await createCleanRunFactory("ok-1", { vulnerable: true });
    const badCleanF2Base = await createCleanRunFactory("bad-clean-2", {
      vulnerable: true,
    });
    const badCleanF2: VerificationRunFactory = async () => {
      const ctx = await badCleanF2Base();
      return {
        ...ctx,
        dispose: () => {
          throw new Error("teardown timeout");
        },
      };
    };
    const preservedFinding = await verifier.verifyReadRule(makeRule(), [
      okF1,
      badCleanF2,
    ]);
    expect(preservedFinding.verdict).toBe("CONFIRMED");
    expect(preservedFinding.diagnosticReason).toContain("Cleanup warning");
  });

  it("rejects Bob canary collisions and cross-owner canary collisions across runs", async () => {
    const makeCustomCanaryFactory = (
      runId: string,
      aliceCanary: string,
      bobCanary: string,
    ): VerificationRunFactory => {
      return async () => {
        const aliceId = `alice-${runId}`;
        const bobId = `bob-${runId}`;
        const { port } = await startServer((req, res) => {
          const auth = req.headers.authorization;
          if (!auth) {
            res.writeHead(401);
            res.end();
            return;
          }
          if (req.url === `/api/projects/${aliceId}`) {
            res.writeHead(200, { "content-type": "application/json" });
            res.end(JSON.stringify({ id: aliceId, title: aliceCanary }));
            return;
          }
          if (req.url === `/api/projects/${bobId}`) {
            res.writeHead(200, { "content-type": "application/json" });
            res.end(JSON.stringify({ id: bobId, title: bobCanary }));
            return;
          }
          res.writeHead(404);
          res.end();
        });
        const executor = new ControlledHttpExecutor(makeSandbox(port), {
          sessionProvider: makeSessionProvider(),
        });
        activeExecutors.push(executor);
        return {
          runId,
          executor,
          aliceResource: {
            resourceName: "project",
            owner: "alice",
            resourceId: aliceId,
            canaries: [aliceCanary],
          },
          bobResource: {
            resourceName: "project",
            owner: "bob",
            resourceId: bobId,
            canaries: [bobCanary],
          },
        };
      };
    };

    await expect(
      verifier.verifyReadRule(makeRule(), [
        makeCustomCanaryFactory("col-1", "alice-c1", "shared-bob-canary"),
        makeCustomCanaryFactory("col-2", "alice-c2", "shared-bob-canary"),
      ]),
    ).rejects.toThrowError(/disjoint/);

    await expect(
      verifier.verifyReadRule(makeRule(), [
        makeCustomCanaryFactory("col-3", "shared-cross-canary", "bob-c1"),
        makeCustomCanaryFactory("col-4", "alice-c4", "shared-cross-canary"),
      ]),
    ).rejects.toThrowError(/disjoint/);
  });

  it("handles truncated, partial-canary, empty, and malformed JSON attack responses safely", async () => {
    // 1. Truncated attack response -> INCONCLUSIVE with explicit truncation message
    const makeTruncatedRun = (runId: string): VerificationRunFactory => {
      return async () => {
        const aliceCanary = generateCanary("alice");
        const bobCanary = generateCanary("bob");
        const aliceId = `alice-${runId}`;
        const bobId = `bob-${runId}`;

        const { port } = await startServer((req, res) => {
          const auth = req.headers.authorization;
          if (!auth) {
            res.writeHead(401);
            res.end();
            return;
          }
          if (req.url === `/api/projects/${aliceId}`) {
            if (auth === "Bearer tok-alice-secret") {
              res.writeHead(200, { "content-type": "application/json" });
              res.end(JSON.stringify({ id: aliceId, title: aliceCanary }));
              return;
            }
            // Oversized response where canary is past maxResponseBytes
            res.writeHead(200, { "content-type": "text/plain" });
            res.end(`${"X".repeat(200)}${aliceCanary}`);
            return;
          }
          if (req.url === `/api/projects/${bobId}`) {
            res.writeHead(200, { "content-type": "application/json" });
            res.end(JSON.stringify({ id: bobId, title: bobCanary }));
            return;
          }
          res.writeHead(404);
          res.end();
        });

        const executor = new ControlledHttpExecutor(makeSandbox(port), {
          maxResponseBytes: 120,
          sessionProvider: makeSessionProvider(),
        });
        activeExecutors.push(executor);

        return {
          runId,
          executor,
          aliceResource: {
            resourceName: "project",
            owner: "alice",
            resourceId: aliceId,
            canaries: [aliceCanary],
          },
          bobResource: {
            resourceName: "project",
            owner: "bob",
            resourceId: bobId,
            canaries: [bobCanary],
          },
        };
      };
    };

    const truncFinding = await verifier.verifyReadRule(makeRule(), [
      makeTruncatedRun("trunc-1"),
      makeTruncatedRun("trunc-2"),
    ]);
    expect(truncFinding.verdict).toBe("INCONCLUSIVE");
    expect(truncFinding.diagnosticReason).toContain("truncated");

    // 2. Partial canary, empty body, and malformed JSON -> never CONFIRMED
    const makeEdgeAttackRun = (
      runId: string,
      mode: "partial" | "empty" | "malformed",
    ): VerificationRunFactory => {
      return async () => {
        const aliceCanary = generateCanary("alice");
        const bobCanary = generateCanary("bob");
        const aliceId = `alice-${runId}`;
        const bobId = `bob-${runId}`;

        const { port } = await startServer((req, res) => {
          const auth = req.headers.authorization;
          if (!auth) {
            res.writeHead(401);
            res.end();
            return;
          }
          if (req.url === `/api/projects/${aliceId}`) {
            if (auth === "Bearer tok-alice-secret") {
              res.writeHead(200, { "content-type": "application/json" });
              res.end(JSON.stringify({ id: aliceId, title: aliceCanary }));
              return;
            }
            if (mode === "partial") {
              res.writeHead(200, { "content-type": "application/json" });
              res.end(JSON.stringify({ title: aliceCanary.slice(0, 12) }));
              return;
            }
            if (mode === "empty") {
              res.writeHead(200);
              res.end();
              return;
            }
            res.writeHead(200, { "content-type": "application/json" });
            res.end("{not-valid-json");
            return;
          }
          if (req.url === `/api/projects/${bobId}`) {
            res.writeHead(200, { "content-type": "application/json" });
            res.end(JSON.stringify({ id: bobId, title: bobCanary }));
            return;
          }
          res.writeHead(404);
          res.end();
        });

        const executor = new ControlledHttpExecutor(makeSandbox(port), {
          sessionProvider: makeSessionProvider(),
        });
        activeExecutors.push(executor);

        return {
          runId,
          executor,
          aliceResource: {
            resourceName: "project",
            owner: "alice",
            resourceId: aliceId,
            canaries: [aliceCanary],
          },
          bobResource: {
            resourceName: "project",
            owner: "bob",
            resourceId: bobId,
            canaries: [bobCanary],
          },
        };
      };
    };

    for (const mode of ["partial", "empty", "malformed"] as const) {
      const f = await verifier.verifyReadRule(makeRule(), [
        makeEdgeAttackRun(`e1-${mode}`, mode),
        makeEdgeAttackRun(`e2-${mode}`, mode),
      ]);
      expect(f.verdict, mode).toBe("INCONCLUSIVE");
      expect(f.canaryMatched).toBe(false);
    }
  });
});

