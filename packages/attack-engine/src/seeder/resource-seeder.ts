import { randomBytes } from "node:crypto";
import type { PermyxConfig, ResourceSeedConfig } from "@permyx/shared";
import type { ControlledHttpExecutor } from "../executor/http-executor.js";
import {
  AttackEngineError,
  type HttpEvidenceRecord,
  type SupportedHttpMethod,
} from "../executor/types.js";

export type ResourceOwner = "alice" | "bob";

export interface SeededResource {
  readonly resourceName: string;
  readonly owner: ResourceOwner;
  readonly resourceId: string;
  readonly canaries: readonly string[];
}

const DANGEROUS_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function toSupportedMethod(method: string): SupportedHttpMethod {
  switch (method) {
    case "GET":
    case "POST":
    case "PUT":
    case "PATCH":
    case "DELETE":
      return method;
    default:
      throw new AttackEngineError(
        "INVALID_CONFIG",
        `Unsupported HTTP method '${method}' for resource seeding`,
      );
  }
}

/**
 * Generates a cryptographically random per-run canary string.
 */
export function generateCanary(prefix = "permyx_canary"): string {
  return `${prefix}_${randomBytes(12).toString("hex")}`;
}

/**
 * Deep-clones a seed record and injects cryptographically random canaries
 * without mutating the original configuration object.
 */
export function injectCanaries(
  seedRecord: Readonly<Record<string, unknown>>,
): {
  readonly payload: Record<string, unknown>;
  readonly canaries: readonly string[];
} {
  const canaries: string[] = [];
  let injectedIntoString = false;

  function cloneAndInject(value: unknown, isTopLevel: boolean): unknown {
    if (typeof value === "string") {
      if (value.includes("{{canary}}")) {
        const canary = generateCanary();
        canaries.push(canary);
        injectedIntoString = true;
        return value.replaceAll("{{canary}}", canary);
      }
      if (value.startsWith("CANARY_")) {
        const canary = generateCanary();
        canaries.push(canary);
        injectedIntoString = true;
        return canary;
      }
      if (isTopLevel && !injectedIntoString) {
        const canary = generateCanary();
        canaries.push(canary);
        injectedIntoString = true;
        return `${value} [${canary}]`;
      }
      return value;
    }

    if (Array.isArray(value)) {
      return value.map((item) => cloneAndInject(item, false));
    }

    if (value !== null && typeof value === "object") {
      const out: Record<string, unknown> = {};
      for (const [key, val] of Object.entries(
        value as Record<string, unknown>,
      )) {
        if (DANGEROUS_KEYS.has(key)) {
          throw new AttackEngineError(
            "SEEDING_FAILED",
            `Disallowed key '${key}' in seed payload`,
          );
        }
        out[key] = cloneAndInject(val, isTopLevel);
      }
      return out;
    }

    return value;
  }

  const payload = cloneAndInject(seedRecord, true) as Record<string, unknown>;

  if (canaries.length === 0) {
    const canary = generateCanary();
    canaries.push(canary);
    payload.permyxCanary = canary;
  }

  return { payload, canaries };
}

/**
 * Safely extracts a resource ID from a JSON response body using dot-separated
 * property traversal and `Object.hasOwn`.
 */
export function extractResourceId(body: unknown, idField: string): string {
  if (body === null || typeof body !== "object" || Array.isArray(body)) {
    throw new AttackEngineError(
      "SEEDING_FAILED",
      `Unable to extract '${idField}': create response body is not a JSON object`,
    );
  }

  const segments = idField.split(".");
  let current: unknown = body;

  for (const segment of segments) {
    if (segment.length === 0 || DANGEROUS_KEYS.has(segment)) {
      throw new AttackEngineError(
        "SEEDING_FAILED",
        `Disallowed resource idField segment '${segment}'`,
      );
    }
    if (
      current === null ||
      typeof current !== "object" ||
      Array.isArray(current) ||
      !Object.hasOwn(current, segment)
    ) {
      throw new AttackEngineError(
        "SEEDING_FAILED",
        `Resource identifier '${idField}' not found in create response`,
      );
    }
    current = (current as Record<string, unknown>)[segment];
  }

  if (typeof current !== "string" || current.trim().length === 0) {
    throw new AttackEngineError(
      "SEEDING_FAILED",
      `Resource identifier '${idField}' must be a non-empty string`,
    );
  }

  if (DANGEROUS_KEYS.has(current.trim())) {
    throw new AttackEngineError(
      "SEEDING_FAILED",
      `Disallowed resource identifier value '${current}'`,
    );
  }

  return current.trim();
}

/**
 * In-memory registry associating seeded resource IDs with owners and canaries.
 * Never stores passwords or session tokens.
 */
export class SeededResourceRegistry {
  private readonly entries: SeededResource[] = [];

  register(entry: SeededResource): void {
    this.entries.push(entry);
  }

  getByOwner(
    resourceName: string,
    owner: ResourceOwner,
  ): readonly SeededResource[] {
    return this.entries.filter(
      (e) => e.resourceName === resourceName && e.owner === owner,
    );
  }

  getFirst(
    resourceName: string,
    owner: ResourceOwner,
  ): SeededResource | undefined {
    return this.entries.find(
      (e) => e.resourceName === resourceName && e.owner === owner,
    );
  }

  all(): readonly SeededResource[] {
    return [...this.entries];
  }
}

export interface SeedingResult {
  readonly registry: SeededResourceRegistry;
  readonly evidence: readonly HttpEvidenceRecord[];
}

/**
 * Seeds Alice and Bob fixture resources through `ControlledHttpExecutor`.
 */
export class ResourceSeeder {
  private readonly config: PermyxConfig;
  private readonly executor: ControlledHttpExecutor;

  constructor(config: PermyxConfig, executor: ControlledHttpExecutor) {
    this.config = config;
    this.executor = executor;
  }

  async seedAll(): Promise<SeedingResult> {
    const registry = new SeededResourceRegistry();
    const evidence: HttpEvidenceRecord[] = [];

    for (const resource of this.config.resources) {
      await this.seedOwnerRecords(resource, "alice", registry, evidence);
      await this.seedOwnerRecords(resource, "bob", registry, evidence);
    }

    return { registry, evidence };
  }

  private async seedOwnerRecords(
    resource: ResourceSeedConfig,
    owner: ResourceOwner,
    registry: SeededResourceRegistry,
    evidence: HttpEvidenceRecord[],
  ): Promise<void> {
    const records =
      owner === "alice" ? resource.seed.alice : resource.seed.bob;
    const method = toSupportedMethod(resource.endpoint.create.method);

    for (const seedRecord of records) {
      const { payload, canaries } = injectCanaries(seedRecord);
      const recordEvidence = await this.executor.execute({
        actor: owner,
        method,
        path: resource.endpoint.create.path,
        body: payload,
      });
      evidence.push(recordEvidence);

      if (
        recordEvidence.response.status < 200 ||
        recordEvidence.response.status >= 300
      ) {
        throw new AttackEngineError(
          "SEEDING_FAILED",
          `Seeding resource '${resource.name}' for '${owner}' failed with HTTP status ${recordEvidence.response.status}`,
        );
      }

      if (recordEvidence.response.bodyTruncated) {
        throw new AttackEngineError(
          "SEEDING_FAILED",
          `Seeding resource '${resource.name}' for '${owner}' returned a truncated response`,
        );
      }

      const resourceId = extractResourceId(
        recordEvidence.response.body,
        resource.endpoint.idField,
      );

      registry.register({
        resourceName: resource.name,
        owner,
        resourceId,
        canaries,
      });
    }
  }
}

