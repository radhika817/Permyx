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
    } else if (JSON.stringify(bVal) !== JSON.stringify(aVal)) {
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
  before: Readonly<Record<string, unknown>> | null,
  after: Readonly<Record<string, unknown>> | null,
): StateDiff {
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
