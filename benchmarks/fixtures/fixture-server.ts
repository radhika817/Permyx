import { randomUUID } from "node:crypto";
import http from "node:http";
import type { StateInspector } from "@permyx/attack-engine";
import type { PermyxConfig } from "@permyx/shared";
import type { BenchmarkFixturePair } from "./catalog.js";

export interface RunningBenchmarkFixture {
  readonly port: number;
  readonly stateInspector: StateInspector;
  readonly config: PermyxConfig;
  close(): Promise<void>;
}

const NOTE_ALLOWED_UPDATE_FIELDS = new Set(["title", "content", "canaryTag"]);

export function buildBenchmarkPermyxConfig(
  pair: BenchmarkFixturePair,
  variant: "vulnerable" | "secure",
  port: number,
  healthPath = "/health",
): PermyxConfig {
  return {
    schemaVersion: 1,
    target: { name: `${pair.id}-${variant}`, version: "0.1.0", port },
    setup: { installCommand: "pnpm install", startCommand: "node app.mjs" },
    healthCheck: { method: "GET", path: healthPath, timeoutMs: 5000 },
    auth: {
      register: {
        method: "POST",
        path: "/api/auth/register",
        payloadTemplate: { email: "{{email}}", password: "{{password}}" },
      },
      login: {
        method: "POST",
        path: "/api/auth/login",
        payloadTemplate: { email: "{{email}}", password: "{{password}}" },
        tokenExtraction: {
          source: "body",
          path: "token",
          headerName: "Authorization",
          scheme: "Bearer",
        },
      },
    },
    identities: {
      alice: {
        email: "alice@benchmark.test",
        password: "alice-benchmark-password",
      },
      bob: {
        email: "bob@benchmark.test",
        password: "bob-benchmark-password",
      },
    },
    resources: [
      {
        name: pair.resource,
        endpoint: {
          create: { method: "POST", path: pair.routePrefix },
          idField: "_id",
        },
        ownerField: pair.ownerField,
        seed: {
          alice: [
            { title: "Alice Primary Resource", canaryTag: "CANARY_ALICE_1" },
            { title: "Alice Control Resource", canaryTag: "CANARY_ALICE_2" },
          ],
          bob: [{ title: "Bob Resource", canaryTag: "CANARY_BOB_1" }],
        },
      },
    ],
  };
}

/**
 * Starts an isolated, self-contained fixture HTTP server + in-memory document
 * store for a benchmark pair in either `vulnerable` or `secure` mode.
 */
export async function startBenchmarkFixture(
  pair: BenchmarkFixturePair,
  variant: "vulnerable" | "secure",
): Promise<RunningBenchmarkFixture> {
  const users = new Map<string, { id: string; email: string; password: string }>();
  const tokens = new Map<string, string>();
  const docs = new Map<string, Record<string, unknown>>();
  let idSeq = 0;

  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const rawBody = Buffer.concat(chunks).toString("utf8");
      const body = rawBody.trim()
        ? (JSON.parse(rawBody) as Record<string, unknown>)
        : {};
      const parsedUrl = new URL(req.url ?? "/", "http://127.0.0.1");
      const urlPath = parsedUrl.pathname;

      if (req.method === "GET" && urlPath === "/health") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ status: "ok", variant }));
        return;
      }

      if (req.method === "POST" && urlPath === "/api/auth/register") {
        const email = String(body.email ?? "");
        const password = String(body.password ?? "");
        if (users.has(email)) {
          res.writeHead(409, { "content-type": "application/json" });
          res.end(JSON.stringify({ error: "Exists" }));
          return;
        }
        users.set(email, { id: `user-${users.size + 1}`, email, password });
        res.writeHead(201, { "content-type": "application/json" });
        res.end(JSON.stringify({ email }));
        return;
      }

      if (req.method === "POST" && urlPath === "/api/auth/login") {
        const email = String(body.email ?? "");
        const password = String(body.password ?? "");
        const user = users.get(email);
        if (!user || user.password !== password) {
          res.writeHead(401, { "content-type": "application/json" });
          res.end(JSON.stringify({ error: "Invalid credentials" }));
          return;
        }
        const token = `tok_${randomUUID()}`;
        tokens.set(token, user.id);
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ token }));
        return;
      }

      const authHeader = req.headers.authorization;
      const bearer =
        typeof authHeader === "string" && authHeader.startsWith("Bearer ")
          ? authHeader.slice(7)
          : undefined;
      const currentUserId = bearer ? tokens.get(bearer) : undefined;

      if (!currentUserId) {
        res.writeHead(401, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "Unauthorized" }));
        return;
      }

      if (req.method === "POST" && urlPath === pair.routePrefix) {
        idSeq += 1;
        const id = `${pair.resource}-${idSeq}`;
        const record: Record<string, unknown> = {
          _id: id,
          [pair.ownerField]: currentUserId,
          isLocked: false,
          ...body,
          updatedAt: new Date().toISOString(),
        };
        docs.set(id, record);
        res.writeHead(201, { "content-type": "application/json" });
        res.end(JSON.stringify(record));
        return;
      }

      if (urlPath.startsWith(`${pair.routePrefix}/`)) {
        const id = urlPath.slice(pair.routePrefix.length + 1);
        const existing = docs.get(id);
        if (!existing) {
          res.writeHead(404, { "content-type": "application/json" });
          res.end(JSON.stringify({ error: "Not found" }));
          return;
        }

        const isOwner = existing[pair.ownerField] === currentUserId;

        // Pair 04: Query ownerId spoofing
        if (pair.id === "04-note-read-query-owner-spoof" && req.method === "GET") {
          if (variant === "vulnerable") {
            const claimedOwner = parsedUrl.searchParams.get("ownerId");
            // Vulnerable: trusts attacker-supplied ?ownerId or skips user check when omitted
            if (claimedOwner && claimedOwner !== existing[pair.ownerField]) {
              res.writeHead(403, { "content-type": "application/json" });
              res.end(JSON.stringify({ error: "Forbidden" }));
              return;
            }
            res.writeHead(200, { "content-type": "application/json" });
            res.end(JSON.stringify(existing));
            return;
          }
          // Secure: ignores ?ownerId query param and enforces authenticated currentUserId
          if (!isOwner) {
            res.writeHead(403, { "content-type": "application/json" });
            res.end(JSON.stringify({ error: "Forbidden" }));
            return;
          }
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify(existing));
          return;
        }

        // Pair 05: Mass assignment on update
        if (
          pair.id === "05-note-update-mass-assignment" &&
          (req.method === "PUT" || req.method === "PATCH")
        ) {
          if (variant === "vulnerable") {
            // Vulnerable: no owner check and blindly spreads all body fields (mass assignment)
            const updated: Record<string, unknown> = {
              ...existing,
              ...body,
              _id: existing._id,
              updatedAt: new Date().toISOString(),
            };
            docs.set(id, updated);
            res.writeHead(200, { "content-type": "application/json" });
            res.end(JSON.stringify(updated));
            return;
          }
          // Secure: enforces ownership AND allowlists only editable fields (never ownerId/isLocked)
          if (!isOwner) {
            res.writeHead(403, { "content-type": "application/json" });
            res.end(JSON.stringify({ error: "Forbidden" }));
            return;
          }
          const filteredBody: Record<string, unknown> = {};
          for (const [key, val] of Object.entries(body)) {
            if (NOTE_ALLOWED_UPDATE_FIELDS.has(key)) {
              filteredBody[key] = val;
            }
          }
          const updated: Record<string, unknown> = {
            ...existing,
            ...filteredBody,
            _id: existing._id,
            [pair.ownerField]: existing[pair.ownerField],
            updatedAt: new Date().toISOString(),
          };
          docs.set(id, updated);
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify(updated));
          return;
        }

        if (variant === "secure" && !isOwner) {
          res.writeHead(403, { "content-type": "application/json" });
          res.end(JSON.stringify({ error: "Forbidden" }));
          return;
        }

        if (req.method === "GET") {
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify(existing));
          return;
        }

        if (req.method === "PATCH" || req.method === "PUT") {
          const updated: Record<string, unknown> = {
            ...existing,
            ...body,
            _id: existing._id,
            [pair.ownerField]: existing[pair.ownerField],
            updatedAt: new Date().toISOString(),
          };
          docs.set(id, updated);
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify(updated));
          return;
        }

        if (req.method === "DELETE") {
          docs.delete(id);
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({ deleted: true }));
          return;
        }
      }

      res.writeHead(404);
      res.end();
    });
  });

  await new Promise<void>((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const addr = server.address();
  if (!addr || typeof addr === "string") throw new Error("Expected port");

  const config = buildBenchmarkPermyxConfig(pair, variant, addr.port, "/health");

  const stateInspector: StateInspector = {
    async snapshotResource(resourceName, resourceId) {
      if (resourceName !== pair.resource) return null;
      const found = docs.get(resourceId);
      return found ? { ...found } : null;
    },
  };

  return {
    port: addr.port,
    stateInspector,
    config,
    async close() {
      await new Promise<void>((resolve) => {
        server.closeAllConnections?.();
        server.close(() => resolve());
      });
    },
  };
}
