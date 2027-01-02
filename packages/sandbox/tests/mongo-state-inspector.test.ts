import { describe, expect, it } from "vitest";
import {
  DockerClient,
  MongoStateInspector,
  SandboxError,
  compareMongoSnapshots,
  normalizeMongoDocument,
  type CommandResult,
  type CommandRunner,
  type SandboxInstance,
} from "../src/index.js";

function makeReadySandbox(id = "sbx-mongo-1"): SandboxInstance {
  return {
    id,
    projectName: `permyx_sbx_${id}`,
    state: "READY",
    runtimeMode: "trusted-fixture-runc",
    dockerRuntime: "runc",
    isolatedWithGvisor: false,
    apiPort: 3000,
    fixtureName: "mongo-test",
    warnings: [],
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  };
}

function createMockInspector(
  handler: (args: readonly string[]) => CommandResult,
  sandbox: SandboxInstance = makeReadySandbox(),
): MongoStateInspector {
  const runner: CommandRunner = {
    async run(_command, args) {
      return handler(args);
    },
  };
  return new MongoStateInspector({
    sandbox,
    composeFilePath: "infrastructure/compose/docker-compose.fixtures.yml",
    client: new DockerClient(runner),
    resourceMappings: {
      project: {
        collection: "projects",
        idField: "_id",
        ownerField: "ownerId",
        projectionFields: ["title", "tags", "meta"],
      },
    },
  });
}

describe("MongoStateInspector & deterministic normalization", () => {
  it("normalizes ObjectId, Date, nested objects, arrays, and redacts sensitive fields", () => {
    const docA = normalizeMongoDocument({
      z: 1,
      _id: { $oid: "65A1B2C3D4E5F60708091011" },
      createdAt: { $date: "2026-12-30T10:00:00.000Z" },
      meta: { b: "two", a: "one" },
      tags: ["alpha", "beta"],
      password: "should-be-redacted",
      apiKey: "secret-key-value",
    });

    const docB = normalizeMongoDocument({
      apiKey: "different-secret",
      password: "another-password",
      tags: ["alpha", "beta"],
      meta: { a: "one", b: "two" },
      createdAt: { $date: { $numberLong: String(Date.parse("2026-12-30T10:00:00.000Z")) } },
      _id: { $oid: "65a1b2c3d4e5f60708091011" },
      z: 1,
    });

    expect(docA).toEqual(docB);
    expect(docA?._id).toEqual({ $oid: "65a1b2c3d4e5f60708091011" });
    expect(docA?.password).toBe("[REDACTED]");
    expect(docA?.apiKey).toBe("[REDACTED]");
    expect(JSON.stringify(docA)).not.toContain("should-be-redacted");
  });

  it("distinguishes null vs missing fields, number vs string, and ObjectId vs string", () => {
    const withNull = compareMongoSnapshots(
      "project",
      "p1",
      { _id: "p1", note: null },
      { _id: "p1" },
    );
    expect(withNull.kind).toBe("MODIFIED");
    expect(withNull.diff.mutated).toBe(true);
    expect(withNull.changedFields).toEqual(["note"]);

    const numVsStr = compareMongoSnapshots(
      "project",
      "p1",
      { _id: "p1", count: 1 },
      { _id: "p1", count: "1" },
    );
    expect(numVsStr.kind).toBe("MODIFIED");

    const oidVsStr = compareMongoSnapshots(
      "project",
      "p1",
      { _id: { $oid: "65a1b2c3d4e5f60708091011" } },
      { _id: "65a1b2c3d4e5f60708091011" },
    );
    expect(oidVsStr.kind).toBe("MODIFIED");
  });

  it("classifies CREATED, DELETED, MODIFIED, and UNCHANGED including nested and array changes", () => {
    const created = compareMongoSnapshots("project", "p1", null, {
      _id: "p1",
      title: "New",
    });
    expect(created.kind).toBe("CREATED");
    expect(created.diff.mutated).toBe(true);
    expect(created.diff.deleted).toBe(false);

    const deleted = compareMongoSnapshots(
      "project",
      "p1",
      { _id: "p1", title: "Old" },
      null,
    );
    expect(deleted.kind).toBe("DELETED");
    expect(deleted.diff.deleted).toBe(true);
    expect(deleted.diff.mutated).toBe(false);

    const nestedModified = compareMongoSnapshots(
      "project",
      "p1",
      { _id: "p1", meta: { owner: "alice", flags: [1, 2] } },
      { _id: "p1", meta: { owner: "bob", flags: [1, 2, 3] } },
    );
    expect(nestedModified.kind).toBe("MODIFIED");
    expect(nestedModified.changedFields).toEqual(["meta.flags", "meta.owner"]);

    const unchanged = compareMongoSnapshots(
      "project",
      "p1",
      { b: 2, a: 1 },
      { a: 1, b: 2 },
    );
    expect(unchanged.kind).toBe("UNCHANGED");
    expect(unchanged.diff.mutated).toBe(false);
    expect(unchanged.changedFields).toEqual([]);
  });

  it("captures normalized snapshot via docker compose exec and isolates runs by projectName", async () => {
    const seenProjects: string[] = [];

    const makeInspectorForRun = (id: string) =>
      createMockInspector(
        (args) => {
          const pIdx = args.indexOf("-p");
          if (pIdx >= 0) seenProjects.push(args[pIdx + 1] ?? "");
          return {
            stdout: JSON.stringify({
              status: "OK",
              count: 1,
              docs: [
                {
                  _id: { $oid: "65a1b2c3d4e5f60708091011" },
                  ownerId: "alice",
                  title: `Canary-${id}`,
                },
              ],
            }),
            stderr: "",
            exitCode: 0,
          };
        },
        makeReadySandbox(id),
      );

    const i1 = makeInspectorForRun("run1");
    const i2 = makeInspectorForRun("run2");

    const s1 = await i1.snapshotResource("project", "65a1b2c3d4e5f60708091011");
    const s2 = await i2.snapshotResource("project", "65a1b2c3d4e5f60708091011");

    expect(seenProjects).toEqual(["permyx_sbx_run1", "permyx_sbx_run2"]);
    expect(s1?.title).toBe("Canary-run1");
    expect(s2?.title).toBe("Canary-run2");
  });

  it("returns null for missing record and fails closed on errors, missing collection, and ambiguity", async () => {
    const missingRecord = createMockInspector(() => ({
      stdout: JSON.stringify({ status: "OK", count: 0, docs: [] }),
      stderr: "",
      exitCode: 0,
    }));
    expect(await missingRecord.snapshotResource("project", "missing-1")).toBeNull();

    const missingCollection = createMockInspector(() => ({
      stdout: JSON.stringify({ status: "MISSING_COLLECTION" }),
      stderr: "",
      exitCode: 0,
    }));
    await expect(
      missingCollection.snapshotResource("project", "p1"),
    ).rejects.toMatchObject({ code: "MONGO_COLLECTION_MISSING" });

    const ambiguous = createMockInspector(() => ({
      stdout: JSON.stringify({
        status: "OK",
        count: 2,
        docs: [{ _id: "p1" }, { _id: "p1" }],
      }),
      stderr: "",
      exitCode: 0,
    }));
    await expect(ambiguous.snapshotResource("project", "p1")).rejects.toMatchObject({
      code: "AMBIGUOUS_RESOURCE_ATTRIBUTION",
    });

    const invalidJson = createMockInspector(() => ({
      stdout: "not-json",
      stderr: "",
      exitCode: 0,
    }));
    await expect(
      invalidJson.snapshotResource("project", "p1"),
    ).rejects.toMatchObject({ code: "INVALID_SNAPSHOT" });

    const connFail = createMockInspector(() => ({
      stdout: "",
      stderr: "ECONNREFUSED",
      exitCode: 1,
    }));
    await expect(connFail.snapshotResource("project", "p1")).rejects.toMatchObject({
      code: "MONGO_CONNECTION_FAILED",
    });

    const authFail = createMockInspector(() => ({
      stdout: "",
      stderr: "MongoServerError: AuthenticationFailed",
      exitCode: 1,
    }));
    await expect(authFail.snapshotResource("project", "p1")).rejects.toMatchObject({
      code: "MONGO_AUTH_FAILED",
    });

    const timeoutFail = createMockInspector(() => ({
      stdout: "",
      stderr: "operation exceeded time limit maxTimeMS",
      exitCode: 1,
    }));
    await expect(
      timeoutFail.snapshotResource("project", "p1"),
    ).rejects.toMatchObject({ code: "MONGO_TIMEOUT" });

    await expect(
      missingRecord.snapshotResource("unconfigured_resource", "p1"),
    ).rejects.toBeInstanceOf(SandboxError);
  });

  it("rejects non-READY sandboxes and dangerous snapshot keys", () => {
    expect(() =>
      new MongoStateInspector({
        sandbox: { ...makeReadySandbox(), state: "CREATED" },
        composeFilePath: "infrastructure/compose/docker-compose.fixtures.yml",
        client: new DockerClient(),
        resourceMappings: {},
      }),
    ).toThrowError(/must be READY/);

    expect(() =>
      normalizeMongoDocument(JSON.parse('{"__proto__":{"polluted":true}}')),
    ).toThrowError(/disallowed key/);
  });

  it("tags sensitive-named fields with per-run HMAC-SHA256 in MongoStateInspector without exposing raw values", async () => {
    const makeInspector = () =>
      createMockInspector(() => ({
        stdout: JSON.stringify({
          status: "OK",
          count: 1,
          docs: [
            {
              _id: "p1",
              ownerId: "alice",
              apiKey: "super-secret-api-key-1",
              token: "tok-1",
            },
          ],
        }),
        stderr: "",
        exitCode: 0,
      }));

    const inspector1 = makeInspector();
    const snap1a = await inspector1.snapshotResource("project", "p1");
    const snap1b = await inspector1.snapshotResource("project", "p1");

    // Same key in same inspector produces identical HMAC tags
    expect(snap1a?.apiKey).toMatch(/^\[HMAC-SHA256:[0-9a-f]{64}\]$/);
    expect(snap1a?.apiKey).toBe(snap1b?.apiKey);
    expect(JSON.stringify(snap1a)).not.toContain("super-secret-api-key-1");
    expect(JSON.stringify(snap1a)).not.toContain("tok-1");

    // Different inspector (different per-run random key) produces different HMAC tag
    const inspector2 = makeInspector();
    const snap2 = await inspector2.snapshotResource("project", "p1");
    expect(snap2?.apiKey).toMatch(/^\[HMAC-SHA256:[0-9a-f]{64}\]$/);
    expect(snap2?.apiKey).not.toBe(snap1a?.apiKey);
  });
});

