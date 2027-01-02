import type { Verdict } from "@permyx/shared";

export interface BenchmarkCaseOutcome {
  readonly pairId: string;
  readonly variant: "vulnerable" | "secure";
  readonly expectedVerdict: Verdict;
  readonly actualVerdict: Verdict;
  readonly durationMs: number;
  readonly runtimeMode: string;
  readonly isolatedWithGvisor: boolean;
  readonly error?: string;
}

export interface BenchmarkMetricsReport {
  readonly totalCases: number;
  readonly tp: number;
  readonly fp: number;
  readonly tn: number;
  readonly fn: number;
  readonly inconclusive: number;
  readonly precision: number;
  readonly recall: number;
  readonly durationMs: number;
  readonly allMatchedExpected: boolean;
}

/**
 * Computes TP, FP, TN, FN, inconclusive count, precision, and recall.
 * An INCONCLUSIVE verdict is never counted as correct (TP or TN).
 */
export function computeBenchmarkMetrics(
  outcomes: readonly BenchmarkCaseOutcome[],
  totalDurationMs?: number,
): BenchmarkMetricsReport {
  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;
  let inconclusive = 0;
  let summedDuration = 0;

  for (const item of outcomes) {
    summedDuration += item.durationMs;
    if (item.actualVerdict === "INCONCLUSIVE") {
      inconclusive += 1;
      continue;
    }

    if (item.variant === "vulnerable") {
      if (item.actualVerdict === "CONFIRMED") {
        tp += 1;
      } else {
        fn += 1;
      }
    } else {
      if (item.actualVerdict === "NOT_REPRODUCED") {
        tn += 1;
      } else {
        fp += 1;
      }
    }
  }

  const totalVulnerable = outcomes.filter((o) => o.variant === "vulnerable").length;
  const precision = tp + fp > 0 ? tp / (tp + fp) : 0;
  const recall = totalVulnerable > 0 ? tp / totalVulnerable : 0;
  const allMatchedExpected =
    inconclusive === 0 &&
    outcomes.every((o) => o.actualVerdict === o.expectedVerdict);

  return {
    totalCases: outcomes.length,
    tp,
    fp,
    tn,
    fn,
    inconclusive,
    precision,
    recall,
    durationMs: totalDurationMs ?? summedDuration,
    allMatchedExpected,
  };
}

