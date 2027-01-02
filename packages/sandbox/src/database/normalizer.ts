import { createHmac } from "node:crypto";
import type { StateDiff } from "@permyx/shared";
import { SandboxError } from "../sandbox/sandbox-types.js";

const REDACTED_VALUE = "[REDACTED]";
const SENSITIVE_KEY_PATTERN =
  /^(password|secret|token|access_?token|refresh_?token|api_?key|credential|authorization|cookie)$/i;
const DANGEROUS_KEYS = new Set(["__proto__", "constructor", "prototype"]);

export type SnapshotChangeKind =
  | "CREATED"
  | "DELETED"
  | "MODIFIED"
  | "UNCHANGED";

export interface MongoStateComparison {
  readonly kind: SnapshotChangeKind;
  readonly diff: StateDiff;
  readonly changedFields: readonly string[];
}

function hmacTagValue(raw: unknown, hmacKey: Uint8Array): string {
  const normalized = normalizeMongoValue(raw, hmacKey);
  const serialized =
    normalized === null || normalized === undefined
      ? String(normalized)
      : typeof normalized === "object"
        ? JSON.stringify(normalized)
        : `${typeof normalized}:${String(normalized)}`;
  const tag = createHmac("sha256", hmacKey).update(serialized).digest("hex");
  return `[HMAC-SHA256:${tag}]`;
}

/**
 * Deterministically normalizes BSON/EJSON values (ObjectId, Date, nested objects,
 * arrays, null vs missing fields, numbers vs strings) and redacts sensitive keys.
 * When `hmacKey` is provided, sensitive keys are replaced with a per-run HMAC-SHA256
 * tag so state changes can be detected without exposing raw values.
 */
export function normalizeMongoValue(
  value: unknown,
  hmacKey?: Uint8Array,
): unknown {
  if (value === null || value === undefined) {
    return value === undefined ? undefined : null;
  }

  if (value instanceof Date) {
    return { $date: value.toISOString() };
  }

  if (Array.isArray(value)) {
    return value.map((item) => {
      const normalized = normalizeMongoValue(item, hmacKey);
      return normalized === undefined ? null : normalized;
    });
  }

  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;

    // Preserve EJSON ObjectId without coercing to plain string
    if (
      Object.keys(obj).length === 1 &&
      typeof obj.$oid === "string" &&
      Object.hasOwn(obj, "$oid")
    ) {
      return { $oid: obj.$oid.toLowerCase() };
    }

    // Preserve EJSON Date (ISO string, epoch ms, or { $numberLong }) in canonical ISO-8601 form
    if (Object.keys(obj).length === 1 && Object.hasOwn(obj, "$date")) {
      const rawDate = obj.$date;
      let parsed: Date | undefined;
      if (typeof rawDate === "string" || typeof rawDate === "number") {
        parsed = new Date(rawDate);
      } else if (
        rawDate !== null &&
        typeof rawDate === "object" &&
        !Array.isArray(rawDate) &&
        typeof (rawDate as Record<string, unknown>).$numberLong === "string"
      ) {
        parsed = new Date(
          Number((rawDate as Record<string, unknown>).$numberLong),
        );
      }
      if (parsed !== undefined) {
        if (Number.isNaN(parsed.getTime())) {
          throw new SandboxError(
            "INVALID_SNAPSHOT",
            "Snapshot contains an invalid BSON Date value",
          );
        }
        return { $date: parsed.toISOString() };
      }
    }

    const sortedKeys = Object.keys(obj).sort();
    const out: Record<string, unknown> = {};
    for (const key of sortedKeys) {
      if (DANGEROUS_KEYS.has(key)) {
        throw new SandboxError(
          "INVALID_SNAPSHOT",
          `Snapshot contains disallowed key '${key}'`,
        );
      }
      const raw = obj[key];
      if (raw === undefined) continue;
      if (SENSITIVE_KEY_PATTERN.test(key)) {
        out[key] = hmacKey ? hmacTagValue(raw, hmacKey) : REDACTED_VALUE;
      } else {
        const normalized = normalizeMongoValue(raw, hmacKey);
        if (normalized !== undefined) {
          out[key] = normalized;
        }
      }
    }
    return out;
  }

  if (
    typeof value === "string" ||
    typeof value === "number" ||
    typeof value === "boolean"
  ) {
    return value;
  }

  throw new SandboxError(
    "INVALID_SNAPSHOT",
    `Unsupported snapshot value type '${typeof value}'`,
  );
}

/**
 * Normalizes a MongoDB document snapshot into a deterministic plain record.
 */
export function normalizeMongoDocument(
  doc: unknown,
  hmacKey?: Uint8Array,
): Readonly<Record<string, unknown>> | null {
  if (doc === null || doc === undefined) {
    return null;
  }
  if (typeof doc !== "object" || Array.isArray(doc)) {
    throw new SandboxError(
      "INVALID_SNAPSHOT",
      "Document snapshot must be a plain object or null",
    );
  }
  return normalizeMongoValue(doc, hmacKey) as Readonly<Record<string, unknown>>;
}

function collectChangedFields(
  before: Readonly<Record<string, unknown>> | null,
  after: Readonly<Record<string, unknown>> | null,
  prefix = "",
): string[] {
  if (before === null && after === null) return [];
  if (before === null) {
    return Object.keys(after ?? {}).map((k) => (prefix ? `${prefix}.${k}` : k));
  }
  if (after === null) {
    return Object.keys(before).map((k) => (prefix ? `${prefix}.${k}` : k));
  }

  const allKeys = new Set([...Object.keys(before), ...Object.keys(after)]);
  const changed: string[] = [];

  for (const key of [...allKeys].sort()) {
    const fieldPath = prefix ? `${prefix}.${key}` : key;
    const hasBefore = Object.hasOwn(before, key);
    const hasAfter = Object.hasOwn(after, key);

    if (hasBefore !== hasAfter) {
      changed.push(fieldPath);
      continue;
    }

    const bVal = before[key];
    const aVal = after[key];

    if (
      bVal !== null &&
      aVal !== null &&
      typeof bVal === "object" &&
      typeof aVal === "object" &&
      !Array.isArray(bVal) &&
      !Array.isArray(aVal)
    ) {
      changed.push(
        ...collectChangedFields(
          bVal as Readonly<Record<string, unknown>>,
          aVal as Readonly<Record<string, unknown>>,
          fieldPath,
        ),
      );
    } else if (JSON.stringify(bVal) !== JSON.stringify(aVal)) {
      changed.push(fieldPath);
    }
  }

  return changed;
}

/**
 * Compares two normalized resource snapshots and classifies CREATED / DELETED / MODIFIED / UNCHANGED.
 */
export function compareMongoSnapshots(
  resourceName: string,
  resourceId: string,
  beforeRaw: Readonly<Record<string, unknown>> | null,
  afterRaw: Readonly<Record<string, unknown>> | null,
): MongoStateComparison {
  try {
    const before = normalizeMongoDocument(beforeRaw);
    const after = normalizeMongoDocument(afterRaw);

    let kind: SnapshotChangeKind;
    if (before === null && after !== null) {
      kind = "CREATED";
    } else if (before !== null && after === null) {
      kind = "DELETED";
    } else if (JSON.stringify(before) !== JSON.stringify(after)) {
      kind = "MODIFIED";
    } else {
      kind = "UNCHANGED";
    }

    const deleted = kind === "DELETED";
    const mutated = kind === "MODIFIED" || kind === "CREATED";
    const changedFields = collectChangedFields(before, after);

    return {
      kind,
      diff: {
        resourceName,
        resourceId,
        before,
        after,
        mutated,
        deleted,
      },
      changedFields,
    };
  } catch (err) {
    if (err instanceof SandboxError) {
      throw err;
    }
    throw new SandboxError(
      "STATE_COMPARISON_FAILED",
      err instanceof Error ? err.message : "Failed to compare snapshots",
    );
  }
}

