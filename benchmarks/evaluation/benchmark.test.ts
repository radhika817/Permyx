import {
  ControlledHttpExecutor,
  DeterministicVerifier,
  ResourceSeeder,
  SessionManager,
  type VerificationRunFactory,
} from "@permyx/attack-engine";
import type { SandboxInstance } from "@permyx/sandbox";
import { describe, expect, it } from "vitest";
import {
  BENCHMARK_FIXTURE_PAIRS,
  type BenchmarkFixturePair,
} from "../fixtures/catalog.js";
import { startBenchmarkFixture } from "../fixtures/fixture-server.js";

function makeReadySandbox(port: number, id: string): SandboxInstance {
  return {
    id,
    projectName: `permyx_bench_${id}`,
    state: "READY",
    runtimeMode: "trusted-fixture-runc",
    dockerRuntime: "runc",
    isolatedWithGvisor: false,
    apiPort: port,
    fixtureName: id,
    warnings: [],
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  };
}

function makeBenchmarkRunFactory(
  pair: BenchmarkFixturePair,
  variant: "vulnerable" | "secure",
  runId: string,
): VerificationRunFactory {
  return async () => {
    const fixture = await startBenchmarkFixture(pair, variant);
    const executor = new ControlledHttpExecutor(
      makeReadySandbox(fixture.port, runId),
    );
    const sessions = new SessionManager({ config: fixture.config, executor });
    executor.setSessionProvider(sessions);
    await sessions.authenticateAll();

    const seeder = new ResourceSeeder(fixture.config, executor);
    const { registry } = await seeder.seedAll();

    const aliceAll = registry.getByOwner(pair.resource, "alice");
    const aliceResource = aliceAll[0]!;
    const aliceControlResource = aliceAll[1]!;
    const bobResource = registry.getFirst(pair.resource, "bob")!;

    return {
      runId,
      executor,
      aliceResource,
      aliceControlResource,
      bobResource,
      stateInspector: fixture.stateInspector,
      updatePayloads: pair.updatePayload
        ? { bobOnAlice: pair.updatePayload }
        : undefined,
      dispose: async () => {
        sessions.clear();
        await executor.dispose();
        await fixture.close();
      },
    };
  };
}

describe("Permyx 10-pair BOLA benchmark", () => {
  const verifier = new DeterministicVerifier();

  it.each(BENCHMARK_FIXTURE_PAIRS)(
    "$id: detects vulnerable=CONFIRMED and secure=NOT_REPRODUCED",
    async (pair) => {
      const vulnFinding = await verifier.verifyRule(pair.accessRule, [
        makeBenchmarkRunFactory(pair, "vulnerable", `${pair.id}-v1`),
        makeBenchmarkRunFactory(pair, "vulnerable", `${pair.id}-v2`),
      ]);
      expect(vulnFinding.verdict).toBe(pair.expectedVulnerableVerdict);

      const secFinding = await verifier.verifyRule(pair.accessRule, [
        makeBenchmarkRunFactory(pair, "secure", `${pair.id}-s1`),
        makeBenchmarkRunFactory(pair, "secure", `${pair.id}-s2`),
      ]);
      expect(secFinding.verdict).toBe(pair.expectedSecureVerdict);
    },
  );
});

