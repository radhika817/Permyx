import http from "node:http";
import type { SandboxInstance } from "@permyx/sandbox";
import type { AccessRule } from "@permyx/shared";
import { afterEach, describe, expect, it } from "vitest";
import {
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
    id: `sbx-wd-${port}`,
    projectName: `permyx_sbx_wd_${port}`,
    state: "READY",
    runtimeMode: "trusted-fixture-runc",
    dockerRuntime: "runc",
    isolatedWithGvisor: false,
    apiPort: port,
    fixtureName: "wd-test",
    warnings: [],
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  };
}

function makeSessions(): SessionProvider {
  return {
    async getSession(actor) {
      if (actor === "alice") {
        return {
          actor: "alice",
          headers: { authorization: "Bearer wd-alice-secret" },
          knownSecrets: ["wd-alice-secret"],
        };
      }
      if (actor === "bob") {
        return {
          actor: "bob",
          headers: { authorization: "Bearer wd-bob-secret" },
          knownSecrets: ["wd-bob-secret"],
        };
      }
      return undefined;
    },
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

interface WriteDeleteBehavior {
  readonly vulnerable?: boolean;
  readonly fake200NoDbChange?: boolean;
  readonly onlyTimestampChange?: boolean;
  readonly failPostAttackSnapshot?: boolean;
  readonly omitStateInspector?: boolean;
}

function makeUpdateRule(overrides: Partial<AccessRule> = {}): AccessRule {
  return {
    id: "rule-update-project",
    resource: "project",
    action: "update",
    method: "PATCH",
    pathTemplate: "/api/projects/:id",
    allowedRelationship: "owner",
    approved: true,
    approvedBy: "security@example.test",
    protectedFields: ["title"],
    ...overrides,
  };
}

function makeDeleteRule(overrides: Partial<AccessRule> = {}): AccessRule {
  return {
    id: "rule-delete-project",
    resource: "project",
    action: "delete",
    method: "DELETE",
    pathTemplate: "/api/projects/:id",
    allowedRelationship: "owner",
    approved: true,
    approvedBy: "security@example.test",
    ...overrides,
  };
}

function makeUpdateRunFactory(
  runId: string,
  behavior: WriteDeleteBehavior,
): VerificationRunFactory {
  return async () => {
    const aliceCanary = generateCanary("alice");
    const bobCanary = generateCanary("bob");
    const aliceId = `alice-u-${runId}`;
    const bobId = `bob-u-${runId}`;

    const db = new Map<string, Record<string, unknown>>([
      [
        aliceId,
        {
          _id: aliceId,
          ownerId: "alice",
          title: aliceCanary,
          updatedAt: "2026-12-30T00:00:00.000Z",
        },
      ],
      [
        bobId,
        {
          _id: bobId,
          ownerId: "bob",
          title: bobCanary,
          updatedAt: "2026-12-30T00:00:00.000Z",
        },
      ],
    ]);

    let attackSnapshotCalls = 0;

    const { port } = await startServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        const auth = req.headers.authorization;
        const actor =
          auth === "Bearer wd-alice-secret"
            ? "alice"
            : auth === "Bearer wd-bob-secret"
              ? "bob"
              : "anonymous";

        if (actor === "anonymous") {
          res.writeHead(401);
          res.end();
          return;
        }

        const id = req.url?.split("/").pop() ?? "";
        const doc = db.get(id);
        if (!doc) {
          res.writeHead(404);
          res.end();
          return;
        }

        const body = chunks.length
          ? (JSON.parse(Buffer.concat(chunks).toString("utf8")) as Record<
            string,
            unknown
          >)
          : {};

        if (doc.ownerId === actor) {
          db.set(id, { ...doc, ...body });
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify(db.get(id)));
          return;
        }

        // Bob attacking Alice
        if (behavior.fake200NoDbChange) {
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({ ok: true }));
          return;
        }

        if (behavior.onlyTimestampChange) {
          db.set(id, { ...doc, updatedAt: new Date().toISOString() });
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify(db.get(id)));
          return;
        }

        if (behavior.vulnerable) {
          db.set(id, { ...doc, ...body });
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify(db.get(id)));
          return;
        }

        res.writeHead(403, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "Forbidden" }));
      });
    });

    const executor = new ControlledHttpExecutor(makeSandbox(port), {
      sessionProvider: makeSessions(),
    });
    activeExecutors.push(executor);

    const stateInspector: StateInspector | undefined = behavior.omitStateInspector
      ? undefined
      : {
        async snapshotResource(_name, resourceId) {
          if (behavior.failPostAttackSnapshot && resourceId === aliceId) {
            attackSnapshotCalls += 1;
            if (attackSnapshotCalls >= 3) {
              throw new Error("Simulated snapshot failure");
            }
          }
          const row = db.get(resourceId);
          return row ? { ...row } : null;
        },
      };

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

    return {
      runId,
      executor,
      aliceResource,
      bobResource,
      stateInspector,
      updatePayloads: {
        aliceOwn: { title: "permyx-alice-control-update" },
        bobOwn: { title: "permyx-bob-control-update" },
        bobOnAlice: { title: "permyx-bob-unauthorized-update" },
      },
    };
  };
}

function makeDeleteRunFactory(
  runId: string,
  behavior: WriteDeleteBehavior,
): VerificationRunFactory {
  return async () => {
    const aliceCanary = generateCanary("alice");
    const aliceCtrlCanary = generateCanary("alice-ctrl");
    const bobCanary = generateCanary("bob");
    const aliceId = `alice-d-${runId}`;
    const aliceCtrlId = `alice-dc-${runId}`;
    const bobId = `bob-d-${runId}`;

    const db = new Map<string, Record<string, unknown>>([
      [aliceId, { _id: aliceId, ownerId: "alice", title: aliceCanary }],
      [aliceCtrlId, { _id: aliceCtrlId, ownerId: "alice", title: aliceCtrlCanary }],
      [bobId, { _id: bobId, ownerId: "bob", title: bobCanary }],
    ]);

    let snapshotCount = 0;

    const { port } = await startServer((req, res) => {
      req.resume();
      req.on("end", () => {
        const auth = req.headers.authorization;
        const actor =
          auth === "Bearer wd-alice-secret"
            ? "alice"
            : auth === "Bearer wd-bob-secret"
              ? "bob"
              : "anonymous";

        if (actor === "anonymous") {
          res.writeHead(401);
          res.end();
          return;
        }

        const id = req.url?.split("/").pop() ?? "";
        const doc = db.get(id);
        if (!doc) {
          res.writeHead(404);
          res.end();
          return;
        }

        if (doc.ownerId === actor) {
          db.delete(id);
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({ deleted: true }));
          return;
        }

        if (behavior.fake200NoDbChange) {
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({ deleted: true }));
          return;
        }

        if (behavior.vulnerable) {
          db.delete(id);
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({ deleted: true }));
          return;
        }

        res.writeHead(403, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "Forbidden" }));
      });
    });

    const executor = new ControlledHttpExecutor(makeSandbox(port), {
      sessionProvider: makeSessions(),
    });
    activeExecutors.push(executor);

    const stateInspector: StateInspector | undefined = behavior.omitStateInspector
      ? undefined
      : {
        async snapshotResource(_name, resourceId) {
          if (behavior.failPostAttackSnapshot && resourceId === aliceId) {
            snapshotCount += 1;
            if (snapshotCount >= 3) {
              throw new Error("Simulated delete snapshot failure");
            }
          }
          const row = db.get(resourceId);
          return row ? { ...row } : null;
        },
      };

    return {
      runId,
      executor,
      aliceResource: {
        resourceName: "project",
        owner: "alice",
        resourceId: aliceId,
        canaries: [aliceCanary],
      },
      aliceControlResource: {
        resourceName: "project",
        owner: "alice",
        resourceId: aliceCtrlId,
        canaries: [aliceCtrlCanary],
      },
      bobResource: {
        resourceName: "project",
        owner: "bob",
        resourceId: bobId,
        canaries: [bobCanary],
      },
      stateInspector,
    };
  };
}

describe("DeterministicVerifier write & delete verification", () => {
  const verifier = new DeterministicVerifier();

  it("confirms vulnerable update when approved rule and DB protected field change reproduce twice", async () => {
    const finding = await verifier.verifyRule(makeUpdateRule(), [
      makeUpdateRunFactory("u1", { vulnerable: true }),
      makeUpdateRunFactory("u2", { vulnerable: true }),
    ]);

    expect(finding.verdict).toBe("CONFIRMED");
    expect(finding.runs).toHaveLength(2);
    expect(finding.runs[0]?.stateDiff?.mutated).toBe(true);
    expect(finding.runs[0]?.stateDiff?.changedFields).toContain("title");
    expect(JSON.stringify(finding)).not.toContain("wd-alice-secret");
    expect(JSON.stringify(finding)).not.toContain("wd-bob-secret");
  });

  it("returns NEEDS_POLICY_REVIEW for unapproved update rule and NOT_REPRODUCED for secure update", async () => {
    const unapproved = await verifier.verifyRule(
      makeUpdateRule({ approved: false, approvedBy: undefined }),
      [
        makeUpdateRunFactory("u-unapp-1", { vulnerable: true }),
        makeUpdateRunFactory("u-unapp-2", { vulnerable: true }),
      ],
    );
    expect(unapproved.verdict).toBe("NEEDS_POLICY_REVIEW");

    const secure = await verifier.verifyRule(makeUpdateRule(), [
      makeUpdateRunFactory("u-sec-1", { vulnerable: false }),
      makeUpdateRunFactory("u-sec-2", { vulnerable: false }),
    ]);
    expect(secure.verdict).toBe("NOT_REPRODUCED");
    expect(secure.runs[0]?.stateDiff?.mutated).toBe(false);
  });

  it("returns INCONCLUSIVE for fake 200 without DB mutation, timestamp-only change, missing snapshot, or missing StateInspector", async () => {
    for (const [label, behavior] of [
      ["fake 200", { fake200NoDbChange: true }],
      ["timestamp only", { onlyTimestampChange: true }],
      ["snapshot failure", { failPostAttackSnapshot: true }],
      ["missing StateInspector", { omitStateInspector: true }],
    ] as const) {
      const finding = await verifier.verifyRule(makeUpdateRule(), [
        makeUpdateRunFactory(`u-inc-1-${label}`, behavior),
        makeUpdateRunFactory(`u-inc-2-${label}`, behavior),
      ]);
      expect(finding.verdict, label).toBe("INCONCLUSIVE");
    }
  });

  it("confirms vulnerable delete via DB disappearance and rejects fake 200 or inspection failures", async () => {
    const confirmed = await verifier.verifyRule(makeDeleteRule(), [
      makeDeleteRunFactory("d1", { vulnerable: true }),
      makeDeleteRunFactory("d2", { vulnerable: true }),
    ]);
    expect(confirmed.verdict).toBe("CONFIRMED");
    expect(confirmed.runs[0]?.stateDiff?.deleted).toBe(true);

    const secure = await verifier.verifyRule(makeDeleteRule(), [
      makeDeleteRunFactory("d-sec-1", { vulnerable: false }),
      makeDeleteRunFactory("d-sec-2", { vulnerable: false }),
    ]);
    expect(secure.verdict).toBe("NOT_REPRODUCED");
    expect(secure.runs[0]?.stateDiff?.deleted).toBe(false);

    const fake200 = await verifier.verifyRule(makeDeleteRule(), [
      makeDeleteRunFactory("d-fake-1", { fake200NoDbChange: true }),
      makeDeleteRunFactory("d-fake-2", { fake200NoDbChange: true }),
    ]);
    expect(fake200.verdict).toBe("INCONCLUSIVE");

    const snapFail = await verifier.verifyRule(makeDeleteRule(), [
      makeDeleteRunFactory("d-snap-1", { failPostAttackSnapshot: true }),
      makeDeleteRunFactory("d-snap-2", { failPostAttackSnapshot: true }),
    ]);
    expect(snapFail.verdict).toBe("INCONCLUSIVE");
  });

  it("does not return NOT_REPRODUCED when a 403 update response still mutates a protected field", async () => {
    const make403MutatingUpdate = (runId: string): VerificationRunFactory => async () => {
      const aliceId = `alice-403u-${runId}`;
      const aliceCtrlId = `alice-403uc-${runId}`;
      const bobId = `bob-403u-${runId}`;
      const db = new Map<string, Record<string, unknown>>([
        [aliceId, { _id: aliceId, ownerId: "alice", title: "Original" }],
        [aliceCtrlId, { _id: aliceCtrlId, ownerId: "alice", title: "OriginalCtrl" }],
        [bobId, { _id: bobId, ownerId: "bob", title: "Bob" }],
      ]);

      const { port } = await startServer((req, res) => {
        const chunks: Buffer[] = [];
        req.on("data", (c: Buffer) => chunks.push(c));
        req.on("end", () => {
          const auth = req.headers.authorization;
          const actor =
            auth === "Bearer wd-alice-secret"
              ? "alice"
              : auth === "Bearer wd-bob-secret"
                ? "bob"
                : "anonymous";
          if (actor === "anonymous") {
            res.writeHead(401);
            res.end();
            return;
          }
          const id = req.url?.split("/").pop() ?? "";
          const doc = db.get(id);
          if (!doc) {
            res.writeHead(404);
            res.end();
            return;
          }
          const body = chunks.length
            ? (JSON.parse(Buffer.concat(chunks).toString("utf8")) as Record<string, unknown>)
            : {};
          if (doc.ownerId === actor) {
            db.set(id, { ...doc, ...body });
            res.writeHead(200, { "content-type": "application/json" });
            res.end(JSON.stringify(db.get(id)));
            return;
          }
          // Bug: mutates DB even though it responds with HTTP 403
          db.set(id, { ...doc, ...body });
          res.writeHead(403, { "content-type": "application/json" });
          res.end(JSON.stringify({ error: "Forbidden" }));
        });
      });

      const executor = new ControlledHttpExecutor(makeSandbox(port), {
        sessionProvider: makeSessions(),
      });
      activeExecutors.push(executor);

      return {
        runId,
        executor,
        aliceResource: { resourceName: "project", owner: "alice", resourceId: aliceId, canaries: [generateCanary("alice")] },
        aliceControlResource: { resourceName: "project", owner: "alice", resourceId: aliceCtrlId, canaries: [generateCanary("alice-ctrl")] },
        bobResource: { resourceName: "project", owner: "bob", resourceId: bobId, canaries: [generateCanary("bob")] },
        updatePayloads: { bobOnAlice: { title: "Tampered" } },
        stateInspector: {
          async snapshotResource(_name, resourceId) {
            const row = db.get(resourceId);
            return row ? structuredClone(row) : null;
          },
        },
      };
    };

    const verifier = new DeterministicVerifier();
    const finding = await verifier.verifyRule(makeUpdateRule(), [
      make403MutatingUpdate("r1"),
      make403MutatingUpdate("r2"),
    ]);
    expect(finding.verdict).toBe("CONFIRMED");
    expect(finding.verdict).not.toBe("NOT_REPRODUCED");
  });

  it("does not return NOT_REPRODUCED when a 403 delete response still deletes the record", async () => {
    const make403DeletingRun = (runId: string): VerificationRunFactory => async () => {
      const aliceId = `alice-403d-${runId}`;
      const aliceCtrlId = `alice-403dc-${runId}`;
      const bobId = `bob-403d-${runId}`;
      const db = new Map<string, Record<string, unknown>>([
        [aliceId, { _id: aliceId, ownerId: "alice", title: "A" }],
        [aliceCtrlId, { _id: aliceCtrlId, ownerId: "alice", title: "AC" }],
        [bobId, { _id: bobId, ownerId: "bob", title: "B" }],
      ]);

      const { port } = await startServer((req, res) => {
        req.resume();
        req.on("end", () => {
          const auth = req.headers.authorization;
          const actor =
            auth === "Bearer wd-alice-secret"
              ? "alice"
              : auth === "Bearer wd-bob-secret"
                ? "bob"
                : "anonymous";
          if (actor === "anonymous") {
            res.writeHead(401);
            res.end();
            return;
          }
          const id = req.url?.split("/").pop() ?? "";
          const doc = db.get(id);
          if (!doc) {
            res.writeHead(404);
            res.end();
            return;
          }
          if (doc.ownerId === actor) {
            db.delete(id);
            res.writeHead(200, { "content-type": "application/json" });
            res.end(JSON.stringify({ deleted: true }));
            return;
          }
          // Bug: deletes record even though it responds with HTTP 403
          db.delete(id);
          res.writeHead(403, { "content-type": "application/json" });
          res.end(JSON.stringify({ error: "Forbidden" }));
        });
      });

      const executor = new ControlledHttpExecutor(makeSandbox(port), {
        sessionProvider: makeSessions(),
      });
      activeExecutors.push(executor);

      return {
        runId,
        executor,
        aliceResource: { resourceName: "project", owner: "alice", resourceId: aliceId, canaries: [generateCanary("alice")] },
        aliceControlResource: { resourceName: "project", owner: "alice", resourceId: aliceCtrlId, canaries: [generateCanary("alice-ctrl")] },
        bobResource: { resourceName: "project", owner: "bob", resourceId: bobId, canaries: [generateCanary("bob")] },
        updatePayloads: { bobOnAlice: { title: "Tampered" } },
        stateInspector: {
          async snapshotResource(_name, resourceId) {
            const row = db.get(resourceId);
            return row ? structuredClone(row) : null;
          },
        },
      };
    };

    const verifier = new DeterministicVerifier();
    const finding = await verifier.verifyRule(makeDeleteRule(), [
      make403DeletingRun("r1"),
      make403DeletingRun("r2"),
    ]);
    expect(finding.verdict).toBe("CONFIRMED");
    expect(finding.verdict).not.toBe("NOT_REPRODUCED");
  });

  it("verifies nested protectedFields (meta.owner vs meta.notes)", async () => {
    const makeNestedRun = (
      runId: string,
      mutateField: "owner" | "notes",
    ): VerificationRunFactory => async () => {
      const aliceId = `alice-nested-${runId}`;
      const aliceCtrlId = `alice-nestedc-${runId}`;
      const bobId = `bob-nested-${runId}`;
      const db = new Map<string, Record<string, unknown>>([
        [
          aliceId,
          { _id: aliceId, ownerId: "alice", meta: { owner: "alice", notes: "init" } },
        ],
        [
          aliceCtrlId,
          { _id: aliceCtrlId, ownerId: "alice", meta: { owner: "alice", notes: "init" } },
        ],
        [
          bobId,
          { _id: bobId, ownerId: "bob", meta: { owner: "bob", notes: "init" } },
        ],
      ]);

      const { port } = await startServer((req, res) => {
        const chunks: Buffer[] = [];
        req.on("data", (c: Buffer) => chunks.push(c));
        req.on("end", () => {
          const auth = req.headers.authorization;
          const actor =
            auth === "Bearer wd-alice-secret"
              ? "alice"
              : auth === "Bearer wd-bob-secret"
                ? "bob"
                : "anonymous";
          if (actor === "anonymous") {
            res.writeHead(401);
            res.end();
            return;
          }
          const id = req.url?.split("/").pop() ?? "";
          const doc = db.get(id);
          if (!doc) {
            res.writeHead(404);
            res.end();
            return;
          }
          const meta = doc.meta as { owner: string; notes: string };
          if (doc.ownerId === actor) {
            db.set(id, { ...doc, meta: { ...meta, owner: `${actor}-updated`, notes: "owner-updated" } });
            res.writeHead(200, { "content-type": "application/json" });
            res.end(JSON.stringify(db.get(id)));
            return;
          }
          db.set(id, {
            ...doc,
            meta: {
              ...meta,
              ...(mutateField === "owner" ? { owner: "bob" } : { notes: "bob-note" }),
            },
          });
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify(db.get(id)));
        });
      });

      const executor = new ControlledHttpExecutor(makeSandbox(port), {
        sessionProvider: makeSessions(),
      });
      activeExecutors.push(executor);

      return {
        runId,
        executor,
        aliceResource: { resourceName: "project", owner: "alice", resourceId: aliceId, canaries: [generateCanary("alice")] },
        aliceControlResource: { resourceName: "project", owner: "alice", resourceId: aliceCtrlId, canaries: [generateCanary("alice-ctrl")] },
        bobResource: { resourceName: "project", owner: "bob", resourceId: bobId, canaries: [generateCanary("bob")] },
        updatePayloads: { bobOnAlice: { title: "Tampered" } },
        stateInspector: {
          async snapshotResource(_name, resourceId) {
            const row = db.get(resourceId);
            return row ? structuredClone(row) : null;
          },
        },
      };
    };

    const verifier = new DeterministicVerifier();
    const rule = makeUpdateRule({ protectedFields: ["meta.owner"] });

    const ownerChanged = await verifier.verifyRule(rule, [
      makeNestedRun("o1", "owner"),
      makeNestedRun("o2", "owner"),
    ]);
    expect(ownerChanged.verdict).toBe("CONFIRMED");
    expect(ownerChanged.runs[0]?.stateDiff?.changedFields).toEqual(["meta.owner"]);

    const notesOnlyChanged = await verifier.verifyRule(rule, [
      makeNestedRun("n1", "notes"),
      makeNestedRun("n2", "notes"),
    ]);
    expect(notesOnlyChanged.verdict).toBe("INCONCLUSIVE");
  });

  it("detects null-to-missing and number-to-string protected-field transitions", async () => {
    const makeTransitionRun = (
      runId: string,
      mode: "null-to-missing" | "number-to-string",
    ): VerificationRunFactory => async () => {
      const aliceId = `alice-tr-${runId}`;
      const aliceCtrlId = `alice-trc-${runId}`;
      const bobId = `bob-tr-${runId}`;
      const initialField = mode === "null-to-missing" ? null : 100;
      const db = new Map<string, Record<string, unknown>>([
        [aliceId, { _id: aliceId, ownerId: "alice", protectedVal: initialField }],
        [aliceCtrlId, { _id: aliceCtrlId, ownerId: "alice", protectedVal: initialField }],
        [bobId, { _id: bobId, ownerId: "bob", protectedVal: initialField }],
      ]);

      const { port } = await startServer((req, res) => {
        req.resume();
        req.on("end", () => {
          const auth = req.headers.authorization;
          const actor =
            auth === "Bearer wd-alice-secret"
              ? "alice"
              : auth === "Bearer wd-bob-secret"
                ? "bob"
                : "anonymous";
          if (actor === "anonymous") {
            res.writeHead(401);
            res.end();
            return;
          }
          const id = req.url?.split("/").pop() ?? "";
          const doc = db.get(id);
          if (!doc) {
            res.writeHead(404);
            res.end();
            return;
          }
          if (mode === "null-to-missing") {
            const next = { ...doc };
            delete next.protectedVal;
            db.set(id, next);
          } else {
            db.set(id, { ...doc, protectedVal: "100" });
          }
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify(db.get(id)));
        });
      });

      const executor = new ControlledHttpExecutor(makeSandbox(port), {
        sessionProvider: makeSessions(),
      });
      activeExecutors.push(executor);

      return {
        runId,
        executor,
        aliceResource: { resourceName: "project", owner: "alice", resourceId: aliceId, canaries: [generateCanary("alice")] },
        aliceControlResource: { resourceName: "project", owner: "alice", resourceId: aliceCtrlId, canaries: [generateCanary("alice-ctrl")] },
        bobResource: { resourceName: "project", owner: "bob", resourceId: bobId, canaries: [generateCanary("bob")] },
        updatePayloads: { bobOnAlice: { title: "Tampered" } },
        stateInspector: {
          async snapshotResource(_name, resourceId) {
            const row = db.get(resourceId);
            return row ? structuredClone(row) : null;
          },
        },
      };
    };

    const verifier = new DeterministicVerifier();
    const rule = makeUpdateRule({ protectedFields: ["protectedVal"] });

    const nullToMissing = await verifier.verifyRule(rule, [
      makeTransitionRun("nm1", "null-to-missing"),
      makeTransitionRun("nm2", "null-to-missing"),
    ]);
    expect(nullToMissing.verdict).toBe("CONFIRMED");
    expect(nullToMissing.runs[0]?.stateDiff?.changedFields).toEqual(["protectedVal"]);

    const numToStr = await verifier.verifyRule(rule, [
      makeTransitionRun("ns1", "number-to-string"),
      makeTransitionRun("ns2", "number-to-string"),
    ]);
    expect(numToStr.verdict).toBe("CONFIRMED");
    expect(numToStr.runs[0]?.stateDiff?.changedFields).toEqual(["protectedVal"]);
  });

  it("A3: returns INCONCLUSIVE for redacted sensitive protectedFields without HMAC tags, and CONFIRMED when HMAC tags differ", async () => {
    const { createHmac, randomBytes } = await import("node:crypto");

    const makeSensitiveRun = (
      runId: string,
      mode: "redacted-no-hmac" | "hmac-mutated",
    ): VerificationRunFactory => async () => {
      const aliceId = `alice-sec-${runId}`;
      const aliceCtrlId = `alice-secc-${runId}`;
      const bobId = `bob-sec-${runId}`;
      const perRunHmacKey = randomBytes(32);

      const db = new Map<string, Record<string, unknown>>([
        [aliceId, { _id: aliceId, ownerId: "alice", apiKey: "raw-alice-secret-1" }],
        [aliceCtrlId, { _id: aliceCtrlId, ownerId: "alice", apiKey: "raw-alice-ctrl-1" }],
        [bobId, { _id: bobId, ownerId: "bob", apiKey: "raw-bob-secret-1" }],
      ]);

      const { port } = await startServer((req, res) => {
        req.resume();
        req.on("end", () => {
          const auth = req.headers.authorization;
          const actor =
            auth === "Bearer wd-alice-secret"
              ? "alice"
              : auth === "Bearer wd-bob-secret"
                ? "bob"
                : "anonymous";
          if (actor === "anonymous") {
            res.writeHead(401);
            res.end();
            return;
          }
          const id = req.url?.split("/").pop() ?? "";
          const doc = db.get(id);
          if (!doc) {
            res.writeHead(404);
            res.end();
            return;
          }
          if (doc.ownerId === actor) {
            db.set(id, { ...doc, apiKey: `raw-${actor}-rotated-${runId}` });
            res.writeHead(200, { "content-type": "application/json" });
            res.end(JSON.stringify({ ok: true }));
            return;
          }
          // Bob attacks Alice's apiKey
          db.set(id, { ...doc, apiKey: `raw-attacker-overwritten-${runId}` });
          if (mode === "redacted-no-hmac") {
            res.writeHead(403, { "content-type": "application/json" });
            res.end(JSON.stringify({ error: "Forbidden" }));
          } else {
            res.writeHead(200, { "content-type": "application/json" });
            res.end(JSON.stringify({ ok: true }));
          }
        });
      });

      const executor = new ControlledHttpExecutor(makeSandbox(port), {
        sessionProvider: makeSessions(),
      });
      activeExecutors.push(executor);

      return {
        runId,
        executor,
        aliceResource: { resourceName: "project", owner: "alice", resourceId: aliceId, canaries: [generateCanary("alice")] },
        aliceControlResource: { resourceName: "project", owner: "alice", resourceId: aliceCtrlId, canaries: [generateCanary("alice-ctrl")] },
        bobResource: { resourceName: "project", owner: "bob", resourceId: bobId, canaries: [generateCanary("bob")] },
        updatePayloads: { bobOnAlice: { apiKey: "rotated" } },
        stateInspector: {
          async snapshotResource(_name, resourceId) {
            const row = db.get(resourceId);
            if (!row) return null;
            if (mode === "redacted-no-hmac") {
              return { ...row, apiKey: "[REDACTED]" };
            }
            const tag = createHmac("sha256", perRunHmacKey)
              .update(String(row.apiKey))
              .digest("hex");
            return { ...row, apiKey: `[HMAC-SHA256:${tag}]` };
          },
        },
      };
    };

    const verifier = new DeterministicVerifier();
    const rule = makeUpdateRule({ protectedFields: ["apiKey"] });

    const indeterminate = await verifier.verifyRule(rule, [
      makeSensitiveRun("ind-1", "redacted-no-hmac"),
      makeSensitiveRun("ind-2", "redacted-no-hmac"),
    ]);
    expect(indeterminate.verdict).toBe("INCONCLUSIVE");

    const confirmed = await verifier.verifyRule(rule, [
      makeSensitiveRun("hmac-1", "hmac-mutated"),
      makeSensitiveRun("hmac-2", "hmac-mutated"),
    ]);
    expect(confirmed.verdict).toBe("CONFIRMED");
    expect(JSON.stringify(confirmed)).not.toContain("raw-alice-secret-1");
    expect(JSON.stringify(confirmed)).not.toContain("raw-attacker-overwritten");
  });

  it("A4: rejects missing or empty updatePayloads in TestMatrixPlanner and returns INCONCLUSIVE in DeterministicVerifier", async () => {
    const planner = new TestMatrixPlanner();
    const rule = makeUpdateRule();
    const aliceRes: SeededResource = {
      resourceName: "project",
      owner: "alice",
      resourceId: "a1",
      canaries: [generateCanary("a")],
    };
    const bobRes: SeededResource = {
      resourceName: "project",
      owner: "bob",
      resourceId: "b1",
      canaries: [generateCanary("b")],
    };

    expect(() => planner.planOwnerOnlyMatrix(rule, aliceRes, bobRes)).toThrowError(
      /updatePayloads\.bobOnAlice/,
    );
    expect(() =>
      planner.planOwnerOnlyMatrix(rule, aliceRes, bobRes, {
        updatePayloads: { bobOnAlice: {} },
      }),
    ).toThrowError(/updatePayloads\.bobOnAlice/);

    const verifier = new DeterministicVerifier();
    const makeMissingPayloadRun = (runId: string): VerificationRunFactory => async () => {
      const { port } = await startServer((_req, res) => {
        res.writeHead(200);
        res.end();
      });
      const executor = new ControlledHttpExecutor(makeSandbox(port), {
        sessionProvider: makeSessions(),
      });
      activeExecutors.push(executor);
      return {
        runId,
        executor,
        aliceResource: { resourceName: "project", owner: "alice", resourceId: `a-${runId}`, canaries: [generateCanary("a")] },
        bobResource: { resourceName: "project", owner: "bob", resourceId: `b-${runId}`, canaries: [generateCanary("b")] },
        stateInspector: { async snapshotResource() { return { _id: "x" }; } },
      };
    };

    const finding = await verifier.verifyRule(rule, [
      makeMissingPayloadRun("mp-1"),
      makeMissingPayloadRun("mp-2"),
    ]);
    expect(finding.verdict).toBe("INCONCLUSIVE");
  });
});

