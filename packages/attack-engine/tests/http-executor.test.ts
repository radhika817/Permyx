import http from "node:http";
import type { SandboxInstance } from "@permyx/sandbox";
import { afterEach, describe, expect, it } from "vitest";
import {
  AttackEngineError,
  ControlledHttpExecutor,
  REDACTED_VALUE,
  computeEvidenceSha256,
} from "../src/index.js";

const activeServers: http.Server[] = [];
const activeExecutors: ControlledHttpExecutor[] = [];

async function startTestServer(
  handler: http.RequestListener,
): Promise<{ server: http.Server; port: number }> {
  const server = http.createServer(handler);
  activeServers.push(server);
  await new Promise<void>((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const addr = server.address();
  if (!addr || typeof addr === "string") {
    throw new Error("Expected numeric port");
  }
  return { server, port: addr.port };
}

function makeReadySandbox(port: number): SandboxInstance {
  return {
    id: "sbx-http-test",
    projectName: "permyx_sbx_httptest",
    state: "READY",
    runtimeMode: "trusted-fixture-runc",
    dockerRuntime: "runc",
    isolatedWithGvisor: false,
    apiPort: port,
    fixtureName: "http-test",
    warnings: [],
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  };
}

afterEach(async () => {
  while (activeExecutors.length > 0) {
    const exec = activeExecutors.pop();
    if (exec) {
      await exec.dispose();
    }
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

describe("ControlledHttpExecutor", () => {
  it("supports GET, POST, PUT, PATCH, DELETE and records redacted deterministic evidence", async () => {
    const { port } = await startTestServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        res.writeHead(200, {
          "content-type": "application/json",
          "set-cookie": "sid=secret-cookie-val; HttpOnly",
        });
        res.end(
          JSON.stringify({
            method: req.method,
            path: req.url,
            token: "secret-response-token",
            echo: Buffer.concat(chunks).toString("utf8"),
          }),
        );
      });
    });

    const executor = new ControlledHttpExecutor(makeReadySandbox(port));
    activeExecutors.push(executor);

    const sessionToken = "alice-secret-jwt-999";

    for (const method of ["GET", "POST", "PUT", "PATCH", "DELETE"] as const) {
      const evidence = await executor.execute({
        actor: "alice",
        method,
        path: "/api/projects/1",
        headers: {
          Authorization: `Bearer ${sessionToken}`,
          Cookie: "sid=alice-cookie",
        },
        body: method === "GET" || method === "DELETE" ? undefined : { name: "p1" },
        knownSecrets: [sessionToken],
      });

      expect(evidence.response.status).toBe(200);
      expect(evidence.request.headers.Authorization).toBe(REDACTED_VALUE);
      expect(evidence.request.headers.Cookie).toBe(REDACTED_VALUE);
      expect(evidence.response.headers["set-cookie"]).toBe(REDACTED_VALUE);
      expect(
        (evidence.response.body as Record<string, unknown>).token,
      ).toBe(REDACTED_VALUE);
      expect(JSON.stringify(evidence)).not.toContain(sessionToken);

      const { sha256, ...withoutHash } = evidence;
      expect(sha256).toBe(computeEvidenceSha256(withoutHash));
    }
  });

  it("records 3xx redirects without following Location", async () => {
    let externalCalled = false;
    const external = await startTestServer((_req, res) => {
      externalCalled = true;
      res.end("escaped");
    });

    const target = await startTestServer((_req, res) => {
      res.writeHead(302, {
        location: `http://127.0.0.1:${external.port}/steal`,
      });
      res.end();
    });

    const executor = new ControlledHttpExecutor(makeReadySandbox(target.port));
    activeExecutors.push(executor);

    const evidence = await executor.execute({
      actor: "bob",
      method: "GET",
      path: "/api/redirect",
    });

    expect(evidence.response.status).toBe(302);
    expect(evidence.response.headers.location).toBe(
      `http://127.0.0.1:${external.port}/steal`,
    );
    expect(externalCalled).toBe(false);
  });

  it("aborts and throws REQUEST_TIMEOUT when target stalls", async () => {
    const { port } = await startTestServer((_req, _res) => {
      // Intentionally stall
    });

    const executor = new ControlledHttpExecutor(makeReadySandbox(port), {
      defaultTimeoutMs: 60,
    });
    activeExecutors.push(executor);

    await expect(
      executor.execute({
        actor: "anonymous",
        method: "GET",
        path: "/api/slow",
      }),
    ).rejects.toMatchObject({
      name: "AttackEngineError",
      code: "REQUEST_TIMEOUT",
    });
  });

  it("caps oversized response bodies and marks bodyTruncated=true", async () => {
    const { port } = await startTestServer((_req, res) => {
      res.writeHead(200, { "content-type": "text/plain" });
      res.end("A".repeat(1024));
    });

    const executor = new ControlledHttpExecutor(makeReadySandbox(port), {
      maxResponseBytes: 128,
    });
    activeExecutors.push(executor);

    const evidence = await executor.execute({
      actor: "bob",
      method: "GET",
      path: "/api/large",
    });

    expect(evidence.response.status).toBe(200);
    expect(evidence.response.bodyTruncated).toBe(true);
    expect(String(evidence.response.body).length).toBe(128);
  });

  it("enforces bounded concurrency across parallel requests", async () => {
    let inFlight = 0;
    let maxObservedInFlight = 0;

    const { port } = await startTestServer((_req, res) => {
      inFlight += 1;
      maxObservedInFlight = Math.max(maxObservedInFlight, inFlight);
      setTimeout(() => {
        inFlight -= 1;
        res.writeHead(200, { "content-type": "application/json" });
        res.end('{"ok":true}');
      }, 20);
    });

    const executor = new ControlledHttpExecutor(makeReadySandbox(port), {
      concurrencyLimit: 2,
    });
    activeExecutors.push(executor);

    const results = await Promise.all(
      Array.from({ length: 6 }, (_, i) =>
        executor.execute({
          actor: "alice",
          method: "GET",
          path: `/api/item/${i}`,
        }),
      ),
    );

    expect(results).toHaveLength(6);
    expect(maxObservedInFlight).toBeLessThanOrEqual(2);
    expect(maxObservedInFlight).toBeGreaterThanOrEqual(1);
  });

  it("rejects requests after pool disposal", async () => {
    const { port } = await startTestServer((_req, res) => {
      res.end("ok");
    });

    const executor = new ControlledHttpExecutor(makeReadySandbox(port));
    await executor.dispose();
    expect(executor.isDisposed).toBe(true);

    await expect(
      executor.execute({
        actor: "alice",
        method: "GET",
        path: "/api/health",
      }),
    ).rejects.toThrowError(AttackEngineError);
  });

  it("strips caller Host, framing, hop-by-hop, and Connection-nominated headers and enforces loopback Host", async () => {
    let receivedHeaders: http.IncomingHttpHeaders = {};
    const { port } = await startTestServer((req, res) => {
      receivedHeaders = req.headers;
      res.writeHead(200, { "content-type": "application/json" });
      res.end('{"ok":true}');
    });

    const executor = new ControlledHttpExecutor(makeReadySandbox(port));
    activeExecutors.push(executor);

    await executor.execute({
      actor: "bob",
      method: "POST",
      path: "/api/test",
      headers: {
        Host: "evil.example",
        "x-custom-keep": "preserved",
        Connection: "X-Caller-Hop, keep-alive",
        "X-Caller-Hop": "should-be-removed",
        "Proxy-Authorization": "secret",
        TE: "trailers",
        Upgrade: "websocket",
      },
      body: { hello: "world" },
    });

    expect(receivedHeaders.host).toBe(`127.0.0.1:${port}`);
    expect(receivedHeaders["x-custom-keep"]).toBe("preserved");
    expect(receivedHeaders["x-caller-hop"]).toBeUndefined();
    expect(receivedHeaders["proxy-authorization"]).toBeUndefined();
    expect(receivedHeaders.te).toBeUndefined();
    expect(receivedHeaders.upgrade).toBeUndefined();
  });

  it("times out mid-body when server sends headers and partial body then stalls", async () => {
    const { port } = await startTestServer((_req, res) => {
      res.writeHead(200, { "content-type": "text/plain" });
      res.write("partial-");
      // Intentionally stall before res.end()
    });

    const executor = new ControlledHttpExecutor(makeReadySandbox(port), {
      defaultTimeoutMs: 60,
    });
    activeExecutors.push(executor);

    await expect(
      executor.execute({
        actor: "alice",
        method: "GET",
        path: "/api/mid-body-stall",
      }),
    ).rejects.toMatchObject({
      name: "AttackEngineError",
      code: "REQUEST_TIMEOUT",
    });
  });

  it("caps chunked oversized responses without Content-Length and sets bodyTruncated=true", async () => {
    const { port } = await startTestServer((_req, res) => {
      res.writeHead(200, {
        "content-type": "text/plain",
        "transfer-encoding": "chunked",
      });
      res.write("A".repeat(80));
      res.write("B".repeat(80));
      res.write("C".repeat(80));
      res.end();
    });

    const executor = new ControlledHttpExecutor(makeReadySandbox(port), {
      maxResponseBytes: 100,
    });
    activeExecutors.push(executor);

    const evidence = await executor.execute({
      actor: "bob",
      method: "GET",
      path: "/api/chunked-large",
    });

    expect(evidence.response.status).toBe(200);
    expect(evidence.response.bodyTruncated).toBe(true);
    expect(String(evidence.response.body).length).toBe(100);
  });

  it("allows active requests to complete on dispose() while rejecting queued and new requests", async () => {
    let releaseActive: (() => void) | undefined;
    const activeEntered = new Promise<void>((resolve) => {
      // resolved when first request hits server
      releaseActive = undefined;
      void resolve;
    });
    let markActiveEntered: (() => void) | undefined;
    const enteredPromise = new Promise<void>((resolve) => {
      markActiveEntered = resolve;
    });
    void activeEntered;

    const { port } = await startTestServer((_req, res) => {
      markActiveEntered?.();
      const finish = () => {
        res.writeHead(200, { "content-type": "application/json" });
        res.end('{"done":true}');
      };
      releaseActive = finish;
    });

    const executor = new ControlledHttpExecutor(makeReadySandbox(port), {
      concurrencyLimit: 1,
    });

    const activePromise = executor.execute({
      actor: "alice",
      method: "GET",
      path: "/api/active",
    });

    await enteredPromise;

    const queuedPromise = executor.execute({
      actor: "bob",
      method: "GET",
      path: "/api/queued",
    });

    const disposePromise = executor.dispose();

    await expect(queuedPromise).rejects.toMatchObject({
      name: "AttackEngineError",
      code: "EXECUTOR_DISPOSED",
    });

    await expect(
      executor.execute({
        actor: "anonymous",
        method: "GET",
        path: "/api/after-dispose",
      }),
    ).rejects.toMatchObject({
      name: "AttackEngineError",
      code: "EXECUTOR_DISPOSED",
    });

    releaseActive?.();
    const activeResult = await activePromise;
    expect(activeResult.response.status).toBe(200);
    await disposePromise;
  });

  it("restricts setSessionProvider() when requests are active, queued, or executor is disposed", async () => {
    let releaseFirst: (() => void) | undefined;
    let markEntered: (() => void) | undefined;
    const entered = new Promise<void>((resolve) => {
      markEntered = resolve;
    });

    let requestCount = 0;
    const { port } = await startTestServer((_req, res) => {
      requestCount += 1;
      if (requestCount === 1) {
        markEntered?.();
        releaseFirst = () => {
          res.writeHead(200);
          res.end("ok");
        };
        return;
      }
      res.writeHead(200);
      res.end("ok");
    });

    const executor = new ControlledHttpExecutor(makeReadySandbox(port), {
      concurrencyLimit: 1,
    });
    const dummyProvider = {
      async getSession() {
        return undefined;
      },
    };

    // Allowed before any requests start
    expect(() => executor.setSessionProvider(dummyProvider)).not.toThrow();

    const activeReq = executor.execute({
      actor: "alice",
      method: "GET",
      path: "/api/one",
    });
    await entered;

    // Rejected while active
    expect(() => executor.setSessionProvider(dummyProvider)).toThrowError(
      /active or queued/,
    );

    const queuedReq = executor.execute({
      actor: "bob",
      method: "GET",
      path: "/api/two",
    });

    // Rejected while queued
    expect(() => executor.setSessionProvider(dummyProvider)).toThrowError(
      /active or queued/,
    );

    releaseFirst?.();
    await activeReq;
    await queuedReq;

    await executor.dispose();
    expect(() => executor.setSessionProvider(dummyProvider)).toThrowError(
      /after executor disposal/,
    );
  });
});
