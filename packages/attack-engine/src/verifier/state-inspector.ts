import type { StateDiff } from "@permyx/shared";

/**
 * Abstraction for reading resource state directly from the fixture database
 * inside the sandbox. Implemented in `@permyx/sandbox` as `MongoStateInspector`.
 */
export interface StateInspector {
  snapshotResource(
    resourceName: string,
    resourceId: string,
  ): Promise<Readonly<Record<string, unknown>> | null>;
}

/**
 * Recursively canonicalizes a snapshot value without mutating the input:
 * - Object keys are sorted lexicographically at every depth.
 * - Objects inside arrays are canonicalized while preserving array order.
 * - `null` vs missing keys and `number` vs `string` distinctions are preserved.
 */
export function canonicalizeSnapshotValue(value: unknown): unknown {
  if (value === null || value === undefined) {
    return value === undefined ? undefined : null;
  }

  if (value instanceof Date) {
    return { $date: value.toISOString() };
  }

  if (Array.isArray(value)) {
    return value.map((item) =>
      item === undefined ? null : canonicalizeSnapshotValue(item),
    );
  }

  if (typeof value === "object") {
    const record = value as Record<string, unknown>;
    const sortedKeys = Object.keys(record).sort();
    const out: Record<string, unknown> = {};
    for (const key of sortedKeys) {
      const raw = record[key];
      if (raw === undefined) continue;
      const canonical = canonicalizeSnapshotValue(raw);
      if (canonical !== undefined) {
        out[key] = canonical;
      }
    }
    return out;
  }

  return value;
}

function canonicalSerialize(value: unknown): string {
  return JSON.stringify(canonicalizeSnapshotValue(value));
}

function collectChangedFields(
  before: Readonly<Record<string, unknown>> | null,
  after: Readonly<Record<string, unknown>> | null,
  prefix = "",
): string[] {
  if (before === null && after === null) return [];
  if (before === null) {
    return Object.keys(after ?? {})
      .sort()
      .map((k) => (prefix ? `${prefix}.${k}` : k));
  }
  if (after === null) {
    return Object.keys(before)
      .sort()
      .map((k) => (prefix ? `${prefix}.${k}` : k));
  }

  const allKeys = new Set([...Object.keys(before), ...Object.keys(after)]);
  const changed: string[] = [];

  for (const key of [...allKeys].sort()) {
    const fieldPath = prefix ? `${prefix}.${key}` : key;
    if (Object.hasOwn(before, key) !== Object.hasOwn(after, key)) {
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
    } else if (canonicalSerialize(bVal) !== canonicalSerialize(aVal)) {
      changed.push(fieldPath);
    }
  }

  return changed;
}

/**
 * Compares pre- and post-request resource snapshots deterministically.
 */
export function computeStateDiff(
  resourceName: string,
  resourceId: string,
  beforeRaw: Readonly<Record<string, unknown>> | null,
  afterRaw: Readonly<Record<string, unknown>> | null,
): StateDiff {
  const before =
    beforeRaw === null
      ? null
      : (canonicalizeSnapshotValue(beforeRaw) as Readonly<
          Record<string, unknown>
        >);
  const after =
    afterRaw === null
      ? null
      : (canonicalizeSnapshotValue(afterRaw) as Readonly<
          Record<string, unknown>
        >);

  const deleted = before !== null && after === null;
  const changedFields = collectChangedFields(before, after);
  const mutated = !deleted && changedFields.length > 0;

  return {
    resourceName,
    resourceId,
    before,
    after,
    mutated,
    deleted,
    changedFields,
  };
}
