import { describe, expect, it } from "vitest";
import { computeBenchmarkMetrics } from "../docker/metrics.js";

describe("computeBenchmarkMetrics", () => {
  it("computes TP, FP, TN, FN, precision, recall, and never counts INCONCLUSIVE as correct", () => {
    const report = computeBenchmarkMetrics(
      [
        {
          pairId: "p1",
          variant: "vulnerable",
          expectedVerdict: "CONFIRMED",
          actualVerdict: "CONFIRMED",
          durationMs: 100,
          runtimeMode: "trusted-fixture-runc",
          isolatedWithGvisor: false,
        },
        {
          pairId: "p2",
          variant: "vulnerable",
          expectedVerdict: "CONFIRMED",
          actualVerdict: "INCONCLUSIVE",
          durationMs: 150,
          runtimeMode: "trusted-fixture-runc",
          isolatedWithGvisor: false,
        },
        {
          pairId: "p1",
          variant: "secure",
          expectedVerdict: "NOT_REPRODUCED",
          actualVerdict: "NOT_REPRODUCED",
          durationMs: 120,
          runtimeMode: "trusted-fixture-runc",
          isolatedWithGvisor: false,
        },
        {
          pairId: "p2",
          variant: "secure",
          expectedVerdict: "NOT_REPRODUCED",
          actualVerdict: "INCONCLUSIVE",
          durationMs: 130,
          runtimeMode: "trusted-fixture-runc",
          isolatedWithGvisor: false,
        },
      ],
      500,
    );

    expect(report.tp).toBe(1);
    expect(report.tn).toBe(1);
    expect(report.fp).toBe(0);
    expect(report.fn).toBe(0);
    expect(report.inconclusive).toBe(2);
    expect(report.precision).toBe(1);
    expect(report.recall).toBe(0.5);
    expect(report.durationMs).toBe(500);
    expect(report.allMatchedExpected).toBe(false);
  });
});

