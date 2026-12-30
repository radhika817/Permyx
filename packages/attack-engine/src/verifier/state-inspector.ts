import type { StateDiff } from "@permyx/shared";

/**
 * Abstraction for reading resource state directly from the fixture database
 * inside the sandbox. Implemented in `@permyx/sandbox` in Milestone 5.3b.
 */
export interface StateInspector {
  snapshotResource(
    resourceName: string,
    resourceId: string,
  ): Promise<Readonly<Record<string, unknown>> | null>;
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
  const mutated =
    !deleted && JSON.stringify(before) !== JSON.stringify(after);

  return {
    resourceName,
    resourceId,
    before,
    after,
    mutated,
    deleted,
  };
}

