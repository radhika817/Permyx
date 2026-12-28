import http from "node:http";
import net from "node:net";
import { afterEach, describe, expect, it } from "vitest";
// @ts-expect-error Untyped .mjs module in infrastructure/docker/ingress
import { createIngressServer, validatePort } from "../../../infrastructure/docker/ingress/server.mjs";

interface StartedServer {
  server: http.Server;
  port: number;
}

const activeServers: http.Server[] = [];

async function listenEphemeral(server: http.Server): Promise<StartedServer> {
  activeServers.push(server);
  await new Promise<void>((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const addr = server.address();
  if (!addr || typeof addr === "string") {
    throw new Error("Expected numeric ephemeral port");
  }
  return { server, port: addr.port };
}

function sendRawTcp(port: number, rawPayload: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const socket = net.connect(port, "127.0.0.1");
    let data = "";
    socket.on("data", (chunk) => {
      data += chunk.toString("utf8");
    });
    socket.on("end", () => resolve(data));
    socket.on("close", () => resolve(data));
    socket.on("error", (err) => {
      if (data.length > 0) resolve(data);
      else reject(err);
    });
    socket.write(rawPayload);
  });
}

afterEach(async () => {
  while (activeServers.length > 0) {
    const srv = activeServers.pop();
    if (!srv) continue;
    await new Promise<void>((resolve) => {
      srv.closeAllConnections?.();
      srv.close(() => resolve());
    });
  }
});

describe("fixture-ingress runtime behavior", () => {
  it("validates UPSTREAM_PORT against integer range 1..65535", () => {
    for (const badPort of [0, -1, 3000.5, 65536, "abc"]) {
      expect(() => validatePort(badPort, "UPSTREAM_PORT")).toThrowError(
        /Invalid UPSTREAM_PORT/,
      );
      expect(() =>
        createIngressServer({ upstreamPort: badPort }),
      ).toThrowError(/Invalid UPSTREAM_PORT/);
    }
    expect(validatePort("3000", "UPSTREAM_PORT")).toBe(3000);
  });

  it("forwards GET and POST requests and preserves end-to-end headers", async () => {
    const upstream = await listenEphemeral(
      http.createServer((req, res) => {
        const chunks: Buffer[] = [];
        req.on("data", (c: Buffer) => chunks.push(c));
        req.on("end", () => {
          res.writeHead(200, {
            "content-type": "application/json",
            "x-end-to-end": "preserved",
          });
          res.end(
            JSON.stringify({
              method: req.method,
              url: req.url,
              customHeader: req.headers["x-client-custom"],
              body: Buffer.concat(chunks).toString("utf8"),
            }),
          );
        });
      }),
    );

    const proxy = await listenEphemeral(
      createIngressServer({
        upstreamHost: "127.0.0.1",
        upstreamPort: upstream.port,
      }),
    );

    const getRes = await fetch(`http://127.0.0.1:${proxy.port}/api/items?a=1`, {
      headers: { "x-client-custom": "hello" },
    });
    expect(getRes.status).toBe(200);
    expect(getRes.headers.get("x-end-to-end")).toBe("preserved");
    expect(await getRes.json()).toEqual({
      method: "GET",
      url: "/api/items?a=1",
      customHeader: "hello",
      body: "",
    });

    const postRes = await fetch(`http://127.0.0.1:${proxy.port}/api/items`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ title: "test" }),
    });
    expect(postRes.status).toBe(200);
    const postJson = (await postRes.json()) as { method: string; body: string };
    expect(postJson.method).toBe("POST");
    expect(JSON.parse(postJson.body)).toEqual({ title: "test" });
  });

  it("rejects CONNECT and Upgrade requests", async () => {
    const upstream = await listenEphemeral(
      http.createServer((_req, res) => res.end("ok")),
    );
    const proxy = await listenEphemeral(
      createIngressServer({
        upstreamHost: "127.0.0.1",
        upstreamPort: upstream.port,
      }),
    );

    const connectResp = await sendRawTcp(
      proxy.port,
      "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
    );
    expect(connectResp).toContain("405 Method Not Allowed");

    const upgradeResp = await sendRawTcp(
      proxy.port,
      "GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
    );
    expect(upgradeResp).toContain("405 Method Not Allowed");
  });

  it("rejects absolute-form URLs and network-path // URLs", async () => {
    const upstream = await listenEphemeral(
      http.createServer((_req, res) => res.end("should-not-reach")),
    );
    const proxy = await listenEphemeral(
      createIngressServer({
        upstreamHost: "127.0.0.1",
        upstreamPort: upstream.port,
      }),
    );

    const absResp = await sendRawTcp(
      proxy.port,
      "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    );
    expect(absResp).toContain("400 Bad Request");

    const netPathResp = await sendRawTcp(
      proxy.port,
      "GET //evil.example/path HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n",
    );
    expect(netPathResp).toContain("400 Bad Request");
  });

  it("strips hop-by-hop, Connection-nominated, and spoofable proxy headers in both directions", async () => {
    let capturedReqHeaders: http.IncomingHttpHeaders = {};
    const upstream = await listenEphemeral(
      http.createServer((req, res) => {
        capturedReqHeaders = req.headers;
        res.writeHead(200, {
          "content-type": "application/json",
          "keep-alive": "timeout=5",
          "proxy-authenticate": "Basic",
          connection: "X-Res-Hop",
          "x-res-hop": "should-be-stripped",
          "x-safe-response": "kept",
        });
        res.end(JSON.stringify({ ok: true }));
      }),
    );

    const proxy = await listenEphemeral(
      createIngressServer({
        upstreamHost: "127.0.0.1",
        upstreamPort: upstream.port,
      }),
    );

    const rawResp = await sendRawTcp(
      proxy.port,
      [
        "GET /headers HTTP/1.1",
        "Host: evil.attacker.test",
        "Forwarded: for=1.2.3.4;host=evil.test",
        "X-Forwarded-Host: evil.test",
        "X-Forwarded-For: 1.2.3.4",
        "Proxy-Authorization: secret",
        "TE: trailers",
        "Connection: , , X-Custom-Hop,, x-another-hop, close",
        "X-Custom-Hop: drop-me",
        "X-Another-Hop: drop-me-too",
        "X-Legit-Header: keep-me",
        "",
        "",
      ].join("\r\n"),
    );

    expect(capturedReqHeaders.host).toBe(`127.0.0.1:${upstream.port}`);
    expect(capturedReqHeaders.forwarded).toBeUndefined();
    expect(capturedReqHeaders["x-forwarded-host"]).toBeUndefined();
    expect(capturedReqHeaders["x-forwarded-for"]).toBeUndefined();
    expect(capturedReqHeaders["proxy-authorization"]).toBeUndefined();
    expect(capturedReqHeaders.te).toBeUndefined();
    expect(capturedReqHeaders["x-custom-hop"]).toBeUndefined();
    expect(capturedReqHeaders["x-another-hop"]).toBeUndefined();
    expect(capturedReqHeaders["x-legit-header"]).toBe("keep-me");

    expect(rawResp).toContain("x-safe-response: kept");
    expect(rawResp.toLowerCase()).not.toContain("x-res-hop");
    expect(rawResp.toLowerCase()).not.toContain("proxy-authenticate");
  });

  it("returns 413 when streaming request body exceeds maxBodyBytes", async () => {
    let upstreamReceivedFullBody = false;
    const upstream = await listenEphemeral(
      http.createServer((req, res) => {
        req.on("data", () => {});
        req.on("end", () => {
          upstreamReceivedFullBody = true;
          res.end("ok");
        });
      }),
    );

    const proxy = await listenEphemeral(
      createIngressServer({
        upstreamHost: "127.0.0.1",
        upstreamPort: upstream.port,
        maxBodyBytes: 128,
      }),
    );

    const resp = await sendRawTcp(
      proxy.port,
      [
        "POST /upload HTTP/1.1",
        "Host: localhost",
        "Transfer-Encoding: chunked",
        "",
        "c8",
        "a".repeat(200),
        "0",
        "",
        "",
      ].join("\r\n"),
    );

    expect(resp).toContain("413 Payload Too Large");
    expect(upstreamReceivedFullBody).toBe(false);
  });

  it("returns 504 on upstream timeout", async () => {
    const upstream = await listenEphemeral(
      http.createServer((_req, _res) => {
        // Intentionally never respond
      }),
    );

    const proxy = await listenEphemeral(
      createIngressServer({
        upstreamHost: "127.0.0.1",
        upstreamPort: upstream.port,
        upstreamTimeoutMs: 50,
      }),
    );

    const res = await fetch(`http://127.0.0.1:${proxy.port}/slow`);
    expect(res.status).toBe(504);
  });

  it("destroys upstream request when client aborts mid-request", async () => {
    let upstreamClosedEarly = false;
    let resolveUpstreamSeen: (() => void) | undefined;
    const upstreamSeen = new Promise<void>((r) => {
      resolveUpstreamSeen = r;
    });
    let resolveUpstreamClosed: (() => void) | undefined;
    const upstreamClosed = new Promise<void>((r) => {
      resolveUpstreamClosed = r;
    });

    const upstream = await listenEphemeral(
      http.createServer((req, _res) => {
        resolveUpstreamSeen?.();
        req.on("close", () => {
          if (!req.complete) {
            upstreamClosedEarly = true;
          }
          resolveUpstreamClosed?.();
        });
      }),
    );

    const proxy = await listenEphemeral(
      createIngressServer({
        upstreamHost: "127.0.0.1",
        upstreamPort: upstream.port,
      }),
    );

    const socket = net.connect(proxy.port, "127.0.0.1");
    socket.write(
      "POST /stream HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1000\r\n\r\npartial",
    );
    await upstreamSeen;
    socket.destroy();
    await upstreamClosed;

    expect(upstreamClosedEarly).toBe(true);
  });
});

