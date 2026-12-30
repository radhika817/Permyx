import http from "node:http";
import type { SandboxInstance } from "@permyx/sandbox";
import type { AccessRule } from "@permyx/shared";
import { afterEach, describe, expect, it } from "vitest";
import {
  ControlledHttpExecutor,
  DeterministicVerifier,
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
});

