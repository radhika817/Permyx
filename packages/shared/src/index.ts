/**
 * Core metadata describing the Permyx platform and current implementation phase.
 */
export interface PermyxPackageInfo {
  readonly name: string;
  readonly version: string;
  readonly phase: string;
  readonly description: string;
  readonly targetRuntime: string;
}

export const PERMYX_INFO: PermyxPackageInfo = {
  name: "Permyx",
  version: "0.1.0",
  phase: "Phase 1 — Proof of verdict (Monorepo Foundation)",
  description:
    "AI-assisted API security testing platform focused on detecting and validating BOLA/IDOR vulnerabilities.",
  targetRuntime: "Node.js 26 LTS",
} as const;

export * from "./config/index.js";
export * from "./verification/types.js";

