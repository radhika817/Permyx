import http from "node:http";
import type { SandboxInstance } from "@permyx/sandbox";
import { parsePermyxConfig, type PermyxConfig } from "@permyx/shared";
import { afterEach, describe, expect, it } from "vitest";
import {
  ControlledHttpExecutor,
  REDACTED_VALUE,
  SessionManager,
} from "../src/index.js";

const BASE_YAML = `
schemaVersion: 1
target:
  name: auth-test-api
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
      name: "{{name}}"
  login:
    method: POST
    path: /api/auth/login
    payloadTemplate:
      email: "{{email}}"
      password: "{{password}}"
    tokenExtraction:
      source: body
      path: token
      headerName: Authorization
      scheme: Bearer
identities:
  alice:
    email: alice@example.test
    password: alice-fixture-secret-password
    name: Alice
  bob:
    email: bob@example.test
    password: bob-fixture-secret-password
    name: Bob
resources:
  - name: project
    endpoint:
      create:
        method: POST
        path: /api/projects
      idField: _id
    ownerField: ownerId
    seed:
      alice:
        - title: Alice Project
      bob:
        - title: Bob Project
`;

function loadConfig(overrides?: (yaml: string) => string): PermyxConfig {
  const raw = overrides ? overrides(BASE_YAML) : BASE_YAML;
  const parsed = parsePermyxConfig(raw);
  if (!parsed.success) {
    throw new Error(`Invalid test config: ${JSON.stringify(parsed.errors)}`);
  }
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
  if (!addr || typeof addr === "string") {
    throw new Error("Expected numeric port");
  }
  return { port: addr.port };
}

function makeSandbox(port: number): SandboxInstance {
  return {
    id: "sbx-auth-test",
    projectName: "permyx_sbx_authtest",
    state: "READY",
    runtimeMode: "trusted-fixture-runc",
    dockerRuntime: "runc",
    isolatedWithGvisor: false,
    apiPort: port,
    fixtureName: "auth-test",
    warnings: [],
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  };
}

afterEach(async () => {
  while (activeExecutors.length > 0) {
    const exec = activeExecutors.pop();
    if (exec) await exec.dispose();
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

describe("SessionManager & ControlledHttpExecutor auth integration", () => {
  it("authenticates Alice & Bob independently, attaches isolated tokens, and redacts all secrets", async () => {
    const aliceToken = "jwt-alice-secret-111";
    const bobToken = "jwt-bob-secret-222";
    const seenAuthHeaders: Array<{ path: string; auth?: string }> = [];

    const { port } = await startServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        const bodyText = Buffer.concat(chunks).toString("utf8");
        const parsed = bodyText ? (JSON.parse(bodyText) as { email?: string }) : {};

        if (req.url === "/api/auth/register") {
          res.writeHead(201, { "content-type": "application/json" });
          res.end(JSON.stringify({ registered: parsed.email }));
          return;
        }

        if (req.url === "/api/auth/login") {
          const token =
            parsed.email === "alice@example.test" ? aliceToken : bobToken;
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({ token }));
          return;
        }

        seenAuthHeaders.push({
          path: req.url ?? "",
          auth: req.headers.authorization,
        });
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ ok: true }));
      });
    });

    const config = loadConfig();
    const executor = new ControlledHttpExecutor(makeSandbox(port));
    activeExecutors.push(executor);

    const sessions = new SessionManager({ config, executor });
    executor.setSessionProvider(sessions);

    const authEvidence = await sessions.authenticateAll();
    const serializedAuthEvidence = JSON.stringify(authEvidence);
    expect(serializedAuthEvidence).not.toContain("alice-fixture-secret-password");
    expect(serializedAuthEvidence).not.toContain("bob-fixture-secret-password");
    expect(serializedAuthEvidence).not.toContain(aliceToken);
    expect(serializedAuthEvidence).not.toContain(bobToken);

    // Caller tries to override Authorization header on Alice's request
    const aliceRes = await executor.execute({
      actor: "alice",
      method: "GET",
      path: "/api/projects/alice-1",
      headers: { Authorization: "Bearer spoofed-caller-token" },
    });
    const bobRes = await executor.execute({
      actor: "bob",
      method: "GET",
      path: "/api/projects/bob-1",
    });
    const anonRes = await executor.execute({
      actor: "anonymous",
      method: "GET",
      path: "/api/projects/public",
    });

    expect(seenAuthHeaders).toEqual([
      { path: "/api/projects/alice-1", auth: `Bearer ${aliceToken}` },
      { path: "/api/projects/bob-1", auth: `Bearer ${bobToken}` },
      { path: "/api/projects/public", auth: undefined },
    ]);

    expect(aliceRes.request.headers.authorization).toBe(REDACTED_VALUE);
    expect(bobRes.request.headers.authorization).toBe(REDACTED_VALUE);
    expect(anonRes.request.headers.authorization).toBeUndefined();
    expect(JSON.stringify([aliceRes, bobRes])).not.toContain(aliceToken);
    expect(JSON.stringify([aliceRes, bobRes])).not.toContain(bobToken);
  });

  it("handles cookie-based sessions, duplicate registration (409), invalidation, clear, and TTL expiry", async () => {
    const cookieToken = "cookie-session-secret-xyz";
    const seenCookies: Array<string | undefined> = [];

    const { port } = await startServer((req, res) => {
      req.resume();
      req.on("end", () => {
        if (req.url === "/api/auth/register") {
          res.writeHead(409, { "content-type": "application/json" });
          res.end(JSON.stringify({ error: "Already exists" }));
          return;
        }
        if (req.url === "/api/auth/login") {
          res.writeHead(200, {
            "set-cookie": `sid=${cookieToken}; HttpOnly`,
          });
          res.end();
          return;
        }
        seenCookies.push(req.headers.cookie);
        res.writeHead(200, { "content-type": "application/json" });
        res.end('{"ok":true}');
      });
    });

    const config = loadConfig((yaml) =>
      yaml.replace(
        "source: body\n      path: token\n      headerName: Authorization\n      scheme: Bearer",
        "source: cookie\n      path: sid",
      ),
    );

    const executor = new ControlledHttpExecutor(makeSandbox(port));
    activeExecutors.push(executor);

    const sessions = new SessionManager({
      config,
      executor,
      ttlMs: 30,
      ignoreDuplicateRegistration: true,
    });
    executor.setSessionProvider(sessions);

    await sessions.authenticateActor("alice");
    await executor.execute({
      actor: "alice",
      method: "GET",
      path: "/api/me",
      headers: { Cookie: "sid=spoofed" },
    });
    expect(seenCookies).toEqual([`sid=${cookieToken}`]);

    // Wait for TTL expiration
    await new Promise((r) => setTimeout(r, 45));
    expect(await sessions.getSession("alice")).toBeUndefined();

    // Re-authenticate, then invalidate & clear
    await sessions.authenticateActor("alice");
    expect(await sessions.getSession("alice")).toBeDefined();
    sessions.invalidate("alice");
    expect(await sessions.getSession("alice")).toBeUndefined();

    await sessions.authenticateAll();
    sessions.clear();
    expect(await sessions.getSession("alice")).toBeUndefined();
    expect(await sessions.getSession("bob")).toBeUndefined();
  });

  it("handles registration failure, login failure, missing token, and clears stale sessions on re-auth failure", async () => {
    let failLogin = false;
    let returnMissingToken = false;
    let failRegister = false;

    const { port } = await startServer((req, res) => {
      req.resume();
      req.on("end", () => {
        if (req.url === "/api/auth/register") {
          res.writeHead(failRegister ? 500 : 201);
          res.end();
          return;
        }
        if (req.url === "/api/auth/login") {
          if (failLogin) {
            res.writeHead(401);
            res.end();
            return;
          }
          res.writeHead(200, { "content-type": "application/json" });
          res.end(
            JSON.stringify(returnMissingToken ? { ok: true } : { token: "t1" }),
          );
          return;
        }
        res.writeHead(200);
        res.end();
      });
    });

    const config = loadConfig();
    const executor = new ControlledHttpExecutor(makeSandbox(port));
    activeExecutors.push(executor);
    const sessions = new SessionManager({ config, executor });

    // Initial success
    await sessions.authenticateActor("alice");
    expect(await sessions.getSession("alice")).toBeDefined();

    // Re-auth fails on login -> stale session must be cleared
    failLogin = true;
    await expect(sessions.authenticateActor("alice")).rejects.toMatchObject({
      code: "AUTH_LOGIN_FAILED",
    });
    expect(await sessions.getSession("alice")).toBeUndefined();
    failLogin = false;

    // Missing token
    returnMissingToken = true;
    await expect(sessions.authenticateActor("alice")).rejects.toMatchObject({
      code: "AUTH_TOKEN_EXTRACTION_FAILED",
    });
    returnMissingToken = false;

    // Registration failure
    failRegister = true;
    await expect(sessions.authenticateActor("bob")).rejects.toMatchObject({
      code: "AUTH_REGISTRATION_FAILED",
    });
  });

  it("enforces timeout and response-size limits during authentication requests", async () => {
    let mode: "timeout" | "oversized" = "timeout";

    const { port } = await startServer((req, res) => {
      req.resume();
      req.on("end", () => {
        if (req.url === "/api/auth/register") {
          res.writeHead(201);
          res.end();
          return;
        }
        if (mode === "timeout") {
          // Stall login response
          return;
        }
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ token: "x".repeat(500) }));
      });
    });

    const config = loadConfig();
    const executor = new ControlledHttpExecutor(makeSandbox(port), {
      defaultTimeoutMs: 60,
      maxResponseBytes: 100,
    });
    activeExecutors.push(executor);
    const sessions = new SessionManager({ config, executor });

    await expect(sessions.authenticateActor("alice")).rejects.toMatchObject({
      code: "REQUEST_TIMEOUT",
    });

    mode = "oversized";
    await expect(sessions.authenticateActor("alice")).rejects.toMatchObject({
      code: "AUTH_TOKEN_EXTRACTION_FAILED",
    });
  });

  it("deduplicates concurrent authenticateActor('alice') calls and preserves final valid session", async () => {
    let loginCount = 0;
    let releaseLogin: (() => void) | undefined;
    const loginGate = new Promise<void>((resolve) => {
      releaseLogin = resolve;
    });

    const { port } = await startServer((req, res) => {
      req.resume();
      req.on("end", () => {
        if (req.url === "/api/auth/register") {
          res.writeHead(201);
          res.end();
          return;
        }
        if (req.url === "/api/auth/login") {
          loginCount += 1;
          void loginGate.then(() => {
            res.writeHead(200, { "content-type": "application/json" });
            res.end(JSON.stringify({ token: "dedup-alice-token" }));
          });
          return;
        }
        res.writeHead(200);
        res.end();
      });
    });

    const config = loadConfig();
    const executor = new ControlledHttpExecutor(makeSandbox(port));
    activeExecutors.push(executor);
    const sessions = new SessionManager({ config, executor });

    const p1 = sessions.authenticateActor("alice");
    const p2 = sessions.authenticateActor("alice");
    releaseLogin?.();

    const [ev1, ev2] = await Promise.all([p1, p2]);
    expect(loginCount).toBe(1);
    expect(ev1).toEqual(ev2);

    const session = await sessions.getSession("alice");
    expect(session?.headers.authorization).toBe("Bearer dedup-alice-token");
  });

  it("rejects 409 when ignoreDuplicateRegistration is false and supports header-source login end-to-end", async () => {
    const seenHeaders: Array<string | undefined> = [];

    const { port } = await startServer((req, res) => {
      req.resume();
      req.on("end", () => {
        if (req.url === "/api/auth/register") {
          res.writeHead(409);
          res.end();
          return;
        }
        if (req.url === "/api/auth/login") {
          res.writeHead(200, { "x-session-token": "Bearer hdr-tok-555" });
          res.end();
          return;
        }
        seenHeaders.push(req.headers["x-api-token"] as string | undefined);
        res.writeHead(200, { "content-type": "application/json" });
        res.end('{"ok":true}');
      });
    });

    const headerConfig = loadConfig((yaml) =>
      yaml.replace(
        "source: body\n      path: token\n      headerName: Authorization\n      scheme: Bearer",
        "source: header\n      path: x-session-token\n      headerName: X-API-Token\n      scheme: Bearer",
      ),
    );

    const executor = new ControlledHttpExecutor(makeSandbox(port));
    activeExecutors.push(executor);

    const strictSessions = new SessionManager({
      config: headerConfig,
      executor,
      ignoreDuplicateRegistration: false,
    });
    await expect(strictSessions.authenticateActor("alice")).rejects.toMatchObject({
      code: "AUTH_REGISTRATION_FAILED",
    });

    const permissiveSessions = new SessionManager({
      config: headerConfig,
      executor,
      ignoreDuplicateRegistration: true,
    });
    executor.setSessionProvider(permissiveSessions);

    await permissiveSessions.authenticateActor("alice");
    await executor.execute({
      actor: "alice",
      method: "GET",
      path: "/api/resource",
    });

    expect(seenHeaders).toEqual(["Bearer hdr-tok-555"]);
  });
});

