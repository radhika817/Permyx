import { describe, expect, it } from "vitest";
import {
  canonicalizeSnapshotValue,
  computeStateDiff,
} from "../src/index.js";

describe("canonicalizeSnapshotValue & computeStateDiff", () => {
  it("treats reordered object keys at the root as UNCHANGED", () => {
    const before = {
      title: "Hello",
      ownerId: "alice",
      meta: { b: 2, a: 1 },
    };
    const after = {
      meta: { a: 1, b: 2 },
      ownerId: "alice",
      title: "Hello",
    };

    const diff = computeStateDiff("note", "n1", before, after);
    expect(diff.mutated).toBe(false);
    expect(diff.deleted).toBe(false);
    expect(diff.changedFields).toEqual([]);
  });

  it("treats reordered keys inside array elements as UNCHANGED", () => {
    const before = {
      tags: [
        { name: "alpha", weight: 1 },
        { weight: 2, name: "beta" },
      ],
    };
    const after = {
      tags: [
        { weight: 1, name: "alpha" },
        { name: "beta", weight: 2 },
      ],
    };

    const diff = computeStateDiff("note", "n1", before, after);
    expect(diff.mutated).toBe(false);
    expect(diff.changedFields).toEqual([]);
  });

  it("canonicalizes nested objects inside arrays without mutating inputs", () => {
    const input = {
      items: [{ z: { d: 4, c: 3 }, a: 1 }],
    };
    const snapshotCopy = structuredClone(input);

    const canonical = canonicalizeSnapshotValue(input) as {
      items: Array<Record<string, unknown>>;
    };

    expect(input).toEqual(snapshotCopy);
    expect(Object.keys(canonical.items[0]!)).toEqual(["a", "z"]);
    expect(Object.keys(canonical.items[0]!.z as Record<string, unknown>)).toEqual(["c", "d"]);
  });

  it("handles nested arrays deterministically", () => {
    const before = {
      matrix: [
        [{ y: 2, x: 1 }],
        [{ b: 2, a: 1 }],
      ],
    };
    const after = {
      matrix: [
        [{ x: 1, y: 2 }],
        [{ a: 1, b: 2 }],
      ],
    };

    const diff = computeStateDiff("note", "n1", before, after);
    expect(diff.mutated).toBe(false);
    expect(diff.changedFields).toEqual([]);
  });

  it("preserves array ordering as semantically meaningful", () => {
    const before = {
      tags: [{ name: "alpha" }, { name: "beta" }],
    };
    const after = {
      tags: [{ name: "beta" }, { name: "alpha" }],
    };

    const diff = computeStateDiff("note", "n1", before, after);
    expect(diff.mutated).toBe(true);
    expect(diff.changedFields).toEqual(["tags"]);
  });

  it("distinguishes null from missing fields", () => {
    const before = {
      ownerNote: null,
    };
    const after = {};

    const diff = computeStateDiff("note", "n1", before, after);
    expect(diff.mutated).toBe(true);
    expect(diff.changedFields).toEqual(["ownerNote"]);
  });

  it("distinguishes number from string values", () => {
    const before = {
      amount: 100,
    };
    const after = {
      amount: "100",
    };

    const diff = computeStateDiff("note", "n1", before, after);
    expect(diff.mutated).toBe(true);
    expect(diff.changedFields).toEqual(["amount"]);
  });

  it("reports multiple changed fields", () => {
    const before = {
      title: "Old",
      isLocked: false,
      unchanged: "same",
    };
    const after = {
      title: "New",
      isLocked: true,
      unchanged: "same",
    };

    const diff = computeStateDiff("note", "n1", before, after);
    expect(diff.mutated).toBe(true);
    expect(diff.changedFields).toEqual(["isLocked", "title"]);
  });
});
