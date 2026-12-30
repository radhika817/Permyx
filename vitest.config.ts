import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: [
      "tests/**/*.test.ts",
      "evaluation/**/*.test.ts",
      "apps/*/tests/**/*.test.ts",
      "packages/*/tests/**/*.test.ts",
      "benchmarks/evaluation/**/*.test.ts",
    ],
  },
});

