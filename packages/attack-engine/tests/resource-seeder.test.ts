import http from "node:http";
import type { SandboxInstance } from "@permyx/sandbox";
import { parsePermyxConfig } from "@permyx/shared";
import { afterEach, describe, expect, it } from "vitest";
import {
  AttackEngineError,
  ControlledHttpExecutor,
  ResourceSeeder,
  SessionManager,
  extractResourceId,
  injectCanaries,
} from "../src/index.js";

const SEED_CONFIG_YAML = `
schemaVersion: 1
target:
  name: seed-test-api
  version: 0.1.0
  port: 3000
setup:
  installCommand: pnpm install
  startCommand: node dist/server.js
healthCheck:
  method: GET
  path: /health
  timeoutMs: 5000
auth:
  register:
    method: POST
    path: /api/auth/register
    payloadTemplate:
      email: "{{email}}"
      password: "{{password}}"
  login:
    method: POST
    path: /api/auth/login
    payloadTemplate:
      email: "{{email}}"
      password: "{{password}}"
    tokenExtraction:
      source: body
      path: token
identities:
  alice:
    email: alice@example.test
    password: alice-seed-secret-password
  bob:
    email: bob@example.test
    password: bob-seed-secret-password
resources:
  - name: project
    endpoint:
      create:
        method: POST
        path: /api/projects
      idField: data._id
    ownerField: ownerId
    seed:
      alice:
        - title: Alice Project
          canaryTag: CANARY_ALICE
      bob:
        - title: Bob Project
          canaryTag: CANARY_BOB
`;

function getSeedConfig() {
  const parsed = parsePermyxConfig(SEED_CONFIG_YAML);
  if (!parsed.success) throw new Error("Invalid seed config");
  return parsed.data;
}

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
    id: "sbx-seed-test",
    projectName: "permyx_sbx_seed",
    state: "READY",
    runtimeMode: "trusted-fixture-runc",
    dockerRuntime: "runc",
    isolatedWithGvisor: false,
    apiPort: port,
    fixtureName: "seed-test",
    warnings: [],
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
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

describe("ResourceSeeder & canary helpers", () => {
  it("extracts resource IDs safely and rejects missing or prototype-sensitive IDs", () => {
    expect(extractResourceId({ data: { _id: "proj-1" } }, "data._id")).toBe(
      "proj-1",
    );

    for (const [body, field] of [
      [{ data: {} }, "data._id"],
      [{ data: { _id: "" } }, "data._id"],
      [{ data: { _id: 123 } }, "data._id"],
      [{ __proto__: { _id: "x" } }, "__proto__._id"],
      [{ data: { _id: "constructor" } }, "data._id"],
    ] as const) {
      expect(() => extractResourceId(body, field)).toThrowError(
        AttackEngineError,
      );
    }
  });

  it("generates unique canaries without mutating the original seed config", () => {
    const original = { title: "Demo", canaryTag: "CANARY_1" };
    const snapshot = structuredClone(original);

    const r1 = injectCanaries(original);
    const r2 = injectCanaries(original);

    expect(original).toEqual(snapshot);
    expect(r1.canaries.length).toBeGreaterThanOrEqual(1);
    expect(r2.canaries.length).toBeGreaterThanOrEqual(1);
    expect(r1.canaries.some((c) => r2.canaries.includes(c))).toBe(false);
    expect(r1.payload.canaryTag).toBe(r1.canaries[r1.canaries.length - 1]);
  });

  it("seeds Alice and Bob resources with isolated ownership and no secrets in registry", async () => {
    let counter = 0;
    const { port } = await startServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        const body = chunks.length
          ? (JSON.parse(Buffer.concat(chunks).toString("utf8")) as Record<
              string,
              unknown
            >)
          : {};
        if (req.url === "/api/auth/register") {
          res.writeHead(201);
          res.end();
          return;
        }
        if (req.url === "/api/auth/login") {
          const tok =
            body.email === "alice@example.test" ? "tok-alice" : "tok-bob";
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({ token: tok }));
          return;
        }
        if (req.url === "/api/projects") {
          counter += 1;
          res.writeHead(201, { "content-type": "application/json" });
          res.end(JSON.stringify({ data: { _id: `id-${counter}` } }));
          return;
        }
        res.writeHead(404);
        res.end();
      });
    });

    const config = getSeedConfig();
    const executor = new ControlledHttpExecutor(makeSandbox(port));
    activeExecutors.push(executor);
    const sessions = new SessionManager({ config, executor });
    executor.setSessionProvider(sessions);
    await sessions.authenticateAll();

    const seeder = new ResourceSeeder(config, executor);
    const { registry, evidence } = await seeder.seedAll();

    const aliceRes = registry.getFirst("project", "alice");
    const bobRes = registry.getFirst("project", "bob");

    expect(aliceRes?.resourceId).toBe("id-1");
    expect(bobRes?.resourceId).toBe("id-2");
    expect(aliceRes?.canaries[0]).not.toBe(bobRes?.canaries[0]);

    const serialized = JSON.stringify({ entries: registry.all(), evidence });
    expect(serialized).not.toContain("alice-seed-secret-password");
    expect(serialized).not.toContain("bob-seed-secret-password");
    expect(serialized).not.toContain("tok-alice");
    expect(serialized).not.toContain("tok-bob");
  });
});
