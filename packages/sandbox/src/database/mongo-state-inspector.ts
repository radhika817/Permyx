import { randomBytes } from "node:crypto";
import type { DockerClient } from "../docker/docker-client.js";
import { SandboxError, type SandboxInstance } from "../sandbox/sandbox-types.js";
import {
  compareMongoSnapshots,
  normalizeMongoDocument,
  type MongoStateComparison,
} from "./normalizer.js";

export const DEFAULT_FIXTURE_DB_NAME = "permyx_fixture";
export const DEFAULT_FIXTURE_DB_SERVICE = "fixture-db";
export const DEFAULT_MONGO_QUERY_TIMEOUT_MS = 5_000;

export interface MongoResourceMapping {
  readonly collection: string;
  readonly idField: string;
  readonly ownerField: string;
  readonly projectionFields?: readonly string[];
}

export interface MongoStateInspectorOptions {
  readonly sandbox: SandboxInstance;
  readonly composeFilePath: string;
  readonly client: DockerClient;
  readonly resourceMappings: Readonly<Record<string, MongoResourceMapping>>;
  readonly databaseName?: string;
  readonly dbServiceName?: string;
  readonly queryTimeoutMs?: number;
}

const SAFE_IDENTIFIER_REGEX = /^[A-Za-z0-9_.-]+$/;

const MONGOSH_SNAPSHOT_SCRIPT = `
const colName = process.env.PERMYX_QUERY_COLLECTION;
const idField = process.env.PERMYX_QUERY_ID_FIELD;
const rawId = process.env.PERMYX_QUERY_ID;
const projRaw = process.env.PERMYX_QUERY_PROJECTION || "";
const maxTimeMs = Number(process.env.PERMYX_QUERY_TIMEOUT_MS || "5000");

const existing = db.getCollectionNames({ name: colName });
if (!existing || existing.length === 0) {
  print(JSON.stringify({ status: "MISSING_COLLECTION" }));
  quit(0);
}

const candidates = [{ [idField]: rawId }];
if (/^[0-9a-fA-F]{24}$/.test(rawId)) {
  candidates.push({ [idField]: new ObjectId(rawId) });
}
const filter = candidates.length === 1 ? candidates[0] : { $or: candidates };

let projection = undefined;
if (projRaw.length > 0) {
  projection = {};
  for (const f of projRaw.split(",")) {
    if (f) projection[f] = 1;
  }
}

const docs = db.getCollection(colName).find(filter, projection).limit(2).maxTimeMS(maxTimeMs).toArray();
print(EJSON.stringify({ status: "OK", count: docs.length, docs }, { relaxed: false }));
`.trim();

function validateMapping(
  resourceName: string,
  mapping: MongoResourceMapping,
): void {
  if (!SAFE_IDENTIFIER_REGEX.test(mapping.collection)) {
    throw new SandboxError(
      "INVALID_CONFIG",
      `Invalid MongoDB collection name for resource '${resourceName}'`,
    );
  }
  if (!SAFE_IDENTIFIER_REGEX.test(mapping.idField)) {
    throw new SandboxError(
      "INVALID_CONFIG",
      `Invalid MongoDB idField for resource '${resourceName}'`,
    );
  }
  if (!SAFE_IDENTIFIER_REGEX.test(mapping.ownerField)) {
    throw new SandboxError(
      "INVALID_CONFIG",
      `Invalid MongoDB ownerField for resource '${resourceName}'`,
    );
  }
}

function classifyMongoshFailure(stderr: string, stdout: string): SandboxError {
  const combined = `${stderr}\n${stdout}`.toLowerCase();
  if (
    combined.includes("authenticationfailed") ||
    combined.includes("unauthorized") ||
    combined.includes("auth")
  ) {
    return new SandboxError(
      "MONGO_AUTH_FAILED",
      "MongoDB authentication failed while inspecting fixture state",
    );
  }
  if (
    combined.includes("timed out") ||
    combined.includes("etimedout") ||
    combined.includes("maxtimems") ||
    combined.includes("exceeded time limit")
  ) {
    return new SandboxError(
      "MONGO_TIMEOUT",
      "MongoDB state inspection query timed out",
    );
  }
  return new SandboxError(
    "MONGO_CONNECTION_FAILED",
    "Failed to query fixture MongoDB inside sandbox",
  );
}

/**
 * Queries the fixture MongoDB container (`fixture-db`) inside a `READY` sandbox
 * via `docker compose exec -T` without exposing MongoDB ports or accepting
 * arbitrary database URIs.
 */
export class MongoStateInspector {
  private readonly sandbox: SandboxInstance;
  private readonly composeFilePath: string;
  private readonly client: DockerClient;
  private readonly resourceMappings: Readonly<
    Record<string, MongoResourceMapping>
  >;
  private readonly databaseName: string;
  private readonly dbServiceName: string;
  private readonly queryTimeoutMs: number;
  private readonly hmacKey: Buffer;

  constructor(options: MongoStateInspectorOptions) {
    if (options.sandbox.state !== "READY") {
      throw new SandboxError(
        "SANDBOX_NOT_READY",
        `Sandbox '${options.sandbox.id}' must be READY before inspecting database state`,
        options.sandbox.id,
      );
    }

    if (!SAFE_IDENTIFIER_REGEX.test(options.databaseName ?? DEFAULT_FIXTURE_DB_NAME)) {
      throw new SandboxError(
        "INVALID_CONFIG",
        "Invalid fixture database name",
        options.sandbox.id,
      );
    }

    for (const [name, mapping] of Object.entries(options.resourceMappings)) {
      validateMapping(name, mapping);
    }

    this.sandbox = options.sandbox;
    this.composeFilePath = options.composeFilePath;
    this.client = options.client;
    this.resourceMappings = options.resourceMappings;
    this.databaseName = options.databaseName ?? DEFAULT_FIXTURE_DB_NAME;
    this.dbServiceName = options.dbServiceName ?? DEFAULT_FIXTURE_DB_SERVICE;
    this.queryTimeoutMs =
      options.queryTimeoutMs ?? DEFAULT_MONGO_QUERY_TIMEOUT_MS;
    this.hmacKey = randomBytes(32);
  }

  /**
   * Implements the `StateInspector` contract: captures a deterministic,
   * normalized snapshot of the target resource record, or `null` if absent.
   */
  async snapshotResource(
    resourceName: string,
    resourceId: string,
  ): Promise<Readonly<Record<string, unknown>> | null> {
    const mapping = this.resourceMappings[resourceName];
    if (!mapping) {
      throw new SandboxError(
        "UNCONFIGURED_RESOURCE",
        `Resource '${resourceName}' is not configured in MongoStateInspector`,
        this.sandbox.id,
      );
    }

    if (
      typeof resourceId !== "string" ||
      resourceId.trim().length === 0 ||
      resourceId.length > 256 ||
      /[\x00-\x1f\x7f]/.test(resourceId)
    ) {
      throw new SandboxError(
        "INVALID_SNAPSHOT",
        "Invalid resourceId provided to MongoStateInspector",
        this.sandbox.id,
      );
    }

    const projectionList = mapping.projectionFields
      ? [
          ...new Set([
            mapping.idField,
            mapping.ownerField,
            ...mapping.projectionFields,
          ]),
        ].join(",")
      : "";

    const res = await this.client.composeExec({
      composeFilePath: this.composeFilePath,
      projectName: this.sandbox.projectName,
      service: this.dbServiceName,
      command: [
        "mongosh",
        "--quiet",
        "--eval",
        MONGOSH_SNAPSHOT_SCRIPT,
        this.databaseName,
      ],
      env: {
        PERMYX_QUERY_COLLECTION: mapping.collection,
        PERMYX_QUERY_ID_FIELD: mapping.idField,
        PERMYX_QUERY_ID: resourceId,
        PERMYX_QUERY_PROJECTION: projectionList,
        PERMYX_QUERY_TIMEOUT_MS: String(this.queryTimeoutMs),
      },
      timeoutMs: this.queryTimeoutMs + 2_000,
    });

    if (res.exitCode !== 0) {
      throw classifyMongoshFailure(res.stderr, res.stdout);
    }

    let payload: {
      status?: string;
      count?: number;
      docs?: unknown[];
    };
    try {
      const lastLine = res.stdout.trim().split("\n").pop() ?? "";
      payload = JSON.parse(lastLine) as typeof payload;
    } catch {
      throw new SandboxError(
        "INVALID_SNAPSHOT",
        "Failed to parse MongoDB snapshot output as JSON",
        this.sandbox.id,
      );
    }

    if (payload.status === "MISSING_COLLECTION") {
      throw new SandboxError(
        "MONGO_COLLECTION_MISSING",
        `Collection '${mapping.collection}' does not exist in fixture database '${this.databaseName}'`,
        this.sandbox.id,
      );
    }

    if (payload.status !== "OK" || !Array.isArray(payload.docs)) {
      throw new SandboxError(
        "INVALID_SNAPSHOT",
        "Unexpected response structure from MongoDB state inspection",
        this.sandbox.id,
      );
    }

    if (payload.docs.length > 1) {
      throw new SandboxError(
        "AMBIGUOUS_RESOURCE_ATTRIBUTION",
        `Multiple (${payload.docs.length}) records matched '${mapping.idField}=${resourceId}' in '${mapping.collection}'`,
        this.sandbox.id,
      );
    }

    if (payload.docs.length === 0) {
      return null;
    }

    return normalizeMongoDocument(payload.docs[0], this.hmacKey);
  }

  /**
   * Compares two snapshots for `resourceName` / `resourceId` deterministically.
   */
  compareSnapshots(
    resourceName: string,
    resourceId: string,
    before: Readonly<Record<string, unknown>> | null,
    after: Readonly<Record<string, unknown>> | null,
  ): MongoStateComparison {
    return compareMongoSnapshots(resourceName, resourceId, before, after);
  }
}

