import type { SandboxInstance } from "@permyx/sandbox";
import { relativePathSchema } from "@permyx/shared";
import { AttackEngineError, type TargetScope } from "./types.js";

/**
 * Binds a `TargetScope` strictly to `http://127.0.0.1:<apiPort>` of a `READY` sandbox.
 */
export function createTargetScope(sandbox: SandboxInstance): TargetScope {
  if (sandbox.state !== "READY") {
    throw new AttackEngineError(
      "SANDBOX_NOT_READY",
      `Sandbox '${sandbox.id}' is in state '${sandbox.state}'; must be READY before executing HTTP requests`,
    );
  }

  if (
    !Number.isInteger(sandbox.apiPort) ||
    sandbox.apiPort < 1 ||
    sandbox.apiPort > 65535
  ) {
    throw new AttackEngineError(
      "SCOPE_VIOLATION",
      `Invalid sandbox API port: ${String(sandbox.apiPort)}`,
    );
  }

  return {
    sandboxId: sandbox.id,
    host: "127.0.0.1",
    port: sandbox.apiPort,
    protocol: "http",
    origin: `http://127.0.0.1:${sandbox.apiPort}`,
  };
}

/**
 * Validates a relative request path against `relativePathSchema` and verifies
 * the resolved URL remains strictly within `scope.origin`.
 */
export function validateRequestTarget(
  scope: TargetScope,
  path: string,
  query?: Readonly<Record<string, string>>,
): string {
  const pathResult = relativePathSchema.safeParse(path);
  if (!pathResult.success) {
    const reason = pathResult.error.issues[0]?.message ?? "Invalid request path";
    throw new AttackEngineError(
      "SCOPE_VIOLATION",
      `Request path rejected by scope guard: ${reason}`,
    );
  }

  let requestTarget = pathResult.data;
  if (query && Object.keys(query).length > 0) {
    const params = new URLSearchParams();
    for (const [k, v] of Object.entries(query)) {
      params.append(k, v);
    }
    const qs = params.toString();
    if (qs.length > 0) {
      requestTarget = `${requestTarget}?${qs}`;
    }
  }

  let resolved: URL;
  try {
    resolved = new URL(requestTarget, scope.origin);
  } catch {
    throw new AttackEngineError(
      "SCOPE_VIOLATION",
      "Failed to construct target URL within scope",
    );
  }

  if (
    resolved.origin !== scope.origin ||
    resolved.protocol !== "http:" ||
    resolved.hostname !== scope.host ||
    resolved.port !== String(scope.port) ||
    resolved.hash !== ""
  ) {
    throw new AttackEngineError(
      "SCOPE_VIOLATION",
      `Resolved target '${resolved.origin}' escapes approved scope '${scope.origin}'`,
    );
  }

  return `${resolved.pathname}${resolved.search}`;
}

