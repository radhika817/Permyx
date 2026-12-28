import { readFile } from "node:fs/promises";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { parse } from "yaml";

interface ComposeService {
  readonly image?: string;
  readonly networks?: readonly string[];
  readonly ports?: readonly string[];
  readonly user?: string;
  readonly read_only?: boolean;
  readonly cap_drop?: readonly string[];
  readonly security_opt?: readonly string[];
  readonly labels?: Readonly<Record<string, string>>;
}

interface ComposeFile {
  readonly services: Readonly<Record<string, ComposeService>>;
  readonly networks: Readonly<
    Record<
      string,
      {
        readonly driver?: string;
        readonly internal?: boolean;
        readonly labels?: Readonly<Record<string, string>>;
      }
    >
  >;
}

const REPO_ROOT = path.resolve(import.meta.dirname, "../../..");

describe("fixture Docker Compose network topology", () => {
  it("isolates fixture-api and fixture-db on internal fixture-db-net behind fixture-ingress", async () => {
    const composePath = path.join(
      REPO_ROOT,
      "infrastructure/compose/docker-compose.fixtures.yml",
    );
    const raw = await readFile(composePath, "utf8");
    const compose = parse(raw) as ComposeFile;

    expect(compose.networks["fixture-db-net"]?.internal).toBe(true);
    expect(compose.networks["fixture-api-net"]?.internal).not.toBe(true);

    const db = compose.services["fixture-db"];
    const api = compose.services["fixture-api"];
    const ingress = compose.services["fixture-ingress"];

    expect(db?.networks).toEqual(["fixture-db-net"]);
    expect(db?.ports).toBeUndefined();

    expect(api?.networks).toEqual(["fixture-db-net"]);
    expect(api?.ports).toBeUndefined();

    expect(ingress?.networks).toEqual(["fixture-db-net", "fixture-api-net"]);
    expect(ingress?.ports).toHaveLength(1);
    expect(ingress?.ports?.[0]).toMatch(/^127\.0\.0\.1:/);

    for (const svc of [db, api, ingress]) {
      expect(svc?.cap_drop).toEqual(["ALL"]);
      expect(svc?.security_opt).toContain("no-new-privileges:true");
      expect(svc?.labels?.["permyx.managed"]).toBe("true");
    }

    expect(api?.read_only).toBe(true);
    expect(ingress?.read_only).toBe(true);
  });

  it("uses a pinned non-root image and strict upstream forwarding for fixture-ingress", async () => {
    const dockerfilePath = path.join(
      REPO_ROOT,
      "infrastructure/docker/ingress/Dockerfile",
    );
    const dockerfile = await readFile(dockerfilePath, "utf8");
    expect(dockerfile).toMatch(/^FROM\s+node:\d+-alpine\d+\.\d+/m);
    expect(dockerfile).not.toMatch(/:latest\b/);
    expect(dockerfile).toMatch(/^USER\s+node$/m);

    const serverPath = path.join(
      REPO_ROOT,
      "infrastructure/docker/ingress/server.mjs",
    );
    const serverCode = await readFile(serverPath, "utf8");
    expect(serverCode).toContain('upstreamHost: "fixture-api"');
    expect(serverCode).toContain('server.on("connect"');
    expect(serverCode).toContain('server.on("upgrade"');
    expect(serverCode).toContain('!req.url.startsWith("/")');
  });
});

