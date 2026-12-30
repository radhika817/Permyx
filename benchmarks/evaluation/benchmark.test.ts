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

  it("Pair 04: query ?ownerId= spoofing succeeds on vulnerable and is rejected on secure", async () => {
    const pair04 = BENCHMARK_FIXTURE_PAIRS.find(
      (p) => p.id === "04-note-read-query-owner-spoof",
    )!;

    for (const variant of ["vulnerable", "secure"] as const) {
      const fixture = await startBenchmarkFixture(pair04, variant);
      const executor = new ControlledHttpExecutor(
        makeReadySandbox(fixture.port, `p04-${variant}`),
      );
      const sessions = new SessionManager({ config: fixture.config, executor });
      executor.setSessionProvider(sessions);
      try {
        await sessions.authenticateAll();
        const seeder = new ResourceSeeder(fixture.config, executor);
        const { registry } = await seeder.seedAll();
        const aliceNote = registry.getFirst(pair04.resource, "alice")!;
        const aliceDoc = await fixture.stateInspector.snapshotResource(
          pair04.resource,
          aliceNote.resourceId,
        );
        const aliceOwnerId = String(aliceDoc?.ownerId ?? "");

        const spoofed = await executor.execute({
          actor: "bob",
          method: "GET",
          path: `/api/notes/${encodeURIComponent(aliceNote.resourceId)}`,
          query: { ownerId: aliceOwnerId },
        });

        if (variant === "vulnerable") {
          expect(spoofed.response.status).toBe(200);
          expect(JSON.stringify(spoofed.response.body)).toContain(aliceNote.canaries[0]!);
        } else {
          expect(spoofed.response.status).toBe(403);
          expect(JSON.stringify(spoofed.response.body)).not.toContain(aliceNote.canaries[0]!);
        }
      } finally {
        sessions.clear();
        await executor.dispose();
        await fixture.close();
      }
    }
  });

  it("Pair 05: mass assignment mutates isLocked in vulnerable; secure rejects Bob and allowlists Alice", async () => {
    const pair05 = BENCHMARK_FIXTURE_PAIRS.find(
      (p) => p.id === "05-note-update-mass-assignment",
    )!;

    // Vulnerable: Bob's mass-assignment payload mutates isLocked in DB
    {
      const fixture = await startBenchmarkFixture(pair05, "vulnerable");
      const executor = new ControlledHttpExecutor(
        makeReadySandbox(fixture.port, "p05-vuln"),
      );
      const sessions = new SessionManager({ config: fixture.config, executor });
      executor.setSessionProvider(sessions);
      try {
        await sessions.authenticateAll();
        const seeder = new ResourceSeeder(fixture.config, executor);
        const { registry } = await seeder.seedAll();
        const aliceNote = registry.getFirst(pair05.resource, "alice")!;

        const res = await executor.execute({
          actor: "bob",
          method: "PATCH",
          path: `/api/notes/${encodeURIComponent(aliceNote.resourceId)}`,
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ title: "Hacked", isLocked: true }),
        });
        expect(res.response.status).toBe(200);

        const after = await fixture.stateInspector.snapshotResource(
          pair05.resource,
          aliceNote.resourceId,
        );
        expect(after?.isLocked).toBe(true);
        expect(after?.title).toBe("Hacked");
      } finally {
        sessions.clear();
        await executor.dispose();
        await fixture.close();
      }
    }

    // Secure: rejects Bob (403) and allowlists only title/content/canaryTag for Alice
    {
      const fixture = await startBenchmarkFixture(pair05, "secure");
      const executor = new ControlledHttpExecutor(
        makeReadySandbox(fixture.port, "p05-sec"),
      );
      const sessions = new SessionManager({ config: fixture.config, executor });
      executor.setSessionProvider(sessions);
      try {
        await sessions.authenticateAll();
        const seeder = new ResourceSeeder(fixture.config, executor);
        const { registry } = await seeder.seedAll();
        const aliceNote = registry.getFirst(pair05.resource, "alice")!;
        const before = await fixture.stateInspector.snapshotResource(
          pair05.resource,
          aliceNote.resourceId,
        );

        const bobAttempt = await executor.execute({
          actor: "bob",
          method: "PATCH",
          path: `/api/notes/${encodeURIComponent(aliceNote.resourceId)}`,
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ title: "Hacked", isLocked: true }),
        });
        expect(bobAttempt.response.status).toBe(403);

        const aliceUpdate = await executor.execute({
          actor: "alice",
          method: "PATCH",
          path: `/api/notes/${encodeURIComponent(aliceNote.resourceId)}`,
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            title: "Updated",
            isLocked: true,
            ownerId: "attacker",
          }),
        });
        expect(aliceUpdate.response.status).toBe(200);

        const after = await fixture.stateInspector.snapshotResource(
          pair05.resource,
          aliceNote.resourceId,
        );
        expect(after?.title).toBe("Updated");
        expect(after?.isLocked).toBe(before?.isLocked);
        expect(after?.ownerId).toBe(before?.ownerId);
      } finally {
        sessions.clear();
        await executor.dispose();
        await fixture.close();
      }
    }
  });
});

