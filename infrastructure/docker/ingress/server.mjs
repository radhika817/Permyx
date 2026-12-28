import http from "node:http";
import path from "node:path";
import { pathToFileURL } from "node:url";

export const DEFAULT_MAX_BODY_BYTES = 10 * 1024 * 1024; // 10 MiB
export const DEFAULT_UPSTREAM_TIMEOUT_MS = 10_000; // 10 seconds

const HOP_BY_HOP_HEADERS = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailers",
  "transfer-encoding",
  "upgrade",
]);

const SPOOFABLE_PROXY_HEADERS = new Set([
  "host",
  "forwarded",
  "x-forwarded-for",
  "x-forwarded-host",
  "x-forwarded-proto",
  "x-forwarded-port",
  "x-real-ip",
  "via",
]);

/**
 * Validates that a port is an integer in 1..65535.
 */
export function validatePort(raw, name) {
  const port = Number(raw);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid ${name}: ${String(raw)}`);
  }
  return port;
}

/**
 * Parses a Connection header value into a lowercase set of nominated header names,
 * safely ignoring empty or malformed tokens.
 */
function parseConnectionHeader(connectionValue) {
  const nominated = new Set();
  const values = Array.isArray(connectionValue)
    ? connectionValue
    : typeof connectionValue === "string"
      ? [connectionValue]
      : [];

  for (const entry of values) {
    for (const part of entry.split(",")) {
      const token = part.trim().toLowerCase();
      if (token.length > 0 && /^[!#$%&'*+\-.^_`|~0-9a-z]+$/.test(token)) {
        nominated.add(token);
      }
    }
  }
  return nominated;
}

/**
 * Filters RFC 9110 hop-by-hop headers, Connection-nominated headers,
 * and (optionally) spoofable proxy identity headers.
 */
export function sanitizeHeaders(rawHeaders, options = {}) {
  const { stripSpoofable = false } = options;
  const connectionNominated = parseConnectionHeader(rawHeaders.connection);
  const cleaned = {};

  for (const [key, value] of Object.entries(rawHeaders)) {
    if (value === undefined) continue;
    const lower = key.toLowerCase();
    if (HOP_BY_HOP_HEADERS.has(lower)) continue;
    if (connectionNominated.has(lower)) continue;
    if (stripSpoofable && SPOOFABLE_PROXY_HEADERS.has(lower)) continue;
    cleaned[key] = value;
  }

  return cleaned;
}

/**
 * Creates the hardened reverse-proxy HTTP server forwarding exclusively
 * to `upstreamHost:upstreamPort`.
 */
export function createIngressServer(options = {}) {
  const upstreamHost = options.upstreamHost ?? "fixture-api";
  const upstreamPort = validatePort(
    options.upstreamPort ?? 3000,
    "UPSTREAM_PORT",
  );
  const maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
  const upstreamTimeoutMs =
    options.upstreamTimeoutMs ?? DEFAULT_UPSTREAM_TIMEOUT_MS;

  const server = http.createServer((req, res) => {
    let finished = false;

    const sendJsonError = (statusCode, payload, closeConnection = false) => {
      if (finished || res.headersSent || res.writableEnded || res.destroyed) {
        return;
      }
      finished = true;
      const headers = { "content-type": "application/json" };
      if (closeConnection) {
        headers.connection = "close";
      }
      res.writeHead(statusCode, headers);
      res.end(JSON.stringify(payload), () => {
        if (closeConnection) {
          req.destroy();
        }
      });
    };

    if (!req.url || !req.url.startsWith("/") || req.url.startsWith("//")) {
      sendJsonError(400, { error: "Only relative origin-form paths allowed" });
      return;
    }

    const declaredLength = req.headers["content-length"];
    if (typeof declaredLength === "string") {
      const parsedLength = Number(declaredLength);
      if (Number.isFinite(parsedLength) && parsedLength > maxBodyBytes) {
        req.resume();
        sendJsonError(413, {
          error: "Request body exceeds maximum allowed size",
        });
        return;
      }
    }

    const outboundHeaders = sanitizeHeaders(req.headers, {
      stripSpoofable: true,
    });
    outboundHeaders.host = `${upstreamHost}:${upstreamPort}`;

    let bodyAborted = false;
    let receivedBytes = 0;

    const upstreamReq = http.request(
      {
        hostname: upstreamHost,
        port: upstreamPort,
        path: req.url,
        method: req.method,
        headers: outboundHeaders,
      },
      (upstreamRes) => {
        if (finished || res.destroyed) {
          upstreamRes.resume();
          return;
        }
        const cleanResHeaders = sanitizeHeaders(upstreamRes.headers, {
          stripSpoofable: false,
        });
        finished = true;
        res.writeHead(upstreamRes.statusCode ?? 502, cleanResHeaders);
        upstreamRes.pipe(res);
      },
    );

    upstreamReq.setTimeout(upstreamTimeoutMs, () => {
      bodyAborted = true;
      upstreamReq.destroy(new Error("UPSTREAM_TIMEOUT"));
    });

    upstreamReq.on("error", (err) => {
      if (err instanceof Error && err.message === "UPSTREAM_TIMEOUT") {
        sendJsonError(504, { error: "Upstream fixture-api timed out" });
        return;
      }
      if (!bodyAborted) {
        sendJsonError(502, { error: "Upstream fixture-api unavailable" });
      } else if (res.headersSent && !res.writableEnded) {
        res.destroy();
      }
    });

    upstreamReq.on("drain", () => {
      if (!bodyAborted && req.isPaused()) {
        req.resume();
      }
    });

    req.on("data", (chunk) => {
      if (bodyAborted) return;
      receivedBytes += chunk.length;
      if (receivedBytes > maxBodyBytes) {
        bodyAborted = true;
        req.pause();
        upstreamReq.destroy();
        sendJsonError(
          413,
          { error: "Request body exceeds maximum allowed size" },
          true,
        );
        return;
      }
      const canContinue = upstreamReq.write(chunk);
      if (!canContinue) {
        req.pause();
      }
    });

    req.on("end", () => {
      if (!bodyAborted && !upstreamReq.destroyed) {
        upstreamReq.end();
      }
    });

    req.on("aborted", () => {
      bodyAborted = true;
      upstreamReq.destroy();
    });

    req.on("error", () => {
      bodyAborted = true;
      upstreamReq.destroy();
    });

    res.on("close", () => {
      if (!res.writableEnded) {
        bodyAborted = true;
        upstreamReq.destroy();
      }
    });
  });

  server.on("connect", (_req, socket) => {
    socket.write("HTTP/1.1 405 Method Not Allowed\r\n\r\n");
    socket.destroy();
  });

  server.on("upgrade", (_req, socket) => {
    socket.write("HTTP/1.1 405 Method Not Allowed\r\n\r\n");
    socket.destroy();
  });

  return server;
}

const isDirectExecution =
  typeof process.argv[1] === "string" &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isDirectExecution) {
  const listenPort = validatePort(process.env.PORT ?? "3000", "PORT");
  const upstreamPort = validatePort(
    process.env.UPSTREAM_PORT ?? String(listenPort),
    "UPSTREAM_PORT",
  );
  const maxBodyBytes = Number(
    process.env.MAX_BODY_BYTES ?? DEFAULT_MAX_BODY_BYTES,
  );
  const upstreamTimeoutMs = Number(
    process.env.UPSTREAM_TIMEOUT_MS ?? DEFAULT_UPSTREAM_TIMEOUT_MS,
  );

  const server = createIngressServer({
    upstreamHost: "fixture-api",
    upstreamPort,
    maxBodyBytes,
    upstreamTimeoutMs,
  });

  server.listen(listenPort, "0.0.0.0", () => {
    process.stdout.write(
      `fixture-ingress listening on 0.0.0.0:${listenPort} -> fixture-api:${upstreamPort}\n`,
    );
  });
}
