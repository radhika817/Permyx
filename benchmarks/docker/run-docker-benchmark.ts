import net from "node:net";
import path from "node:path";
import {
  ControlledHttpExecutor,
  DeterministicVerifier,
  ResourceSeeder,
  SessionManager,
  type VerificationRunFactory,
} from "@permyx/attack-engine";
import {
  DockerClient,
  MongoStateInspector,
  SandboxManager,
  type MongoResourceMapping,
  type SandboxRuntimeMode,
} from "@permyx/sandbox";
import type { PermyxConfig } from "@permyx/shared";
import {
  BENCHMARK_FIXTURE_PAIRS,
  type BenchmarkFixturePair,
} from "../fixtures/catalog.js";
import { buildBenchmarkPermyxConfig } from "../fixtures/fixture-server.js";
import {
  computeBenchmarkMetrics,
  type BenchmarkCaseOutcome,
} from "./metrics.js";

const REPO_ROOT = path.resolve(import.meta.dirname, "../../..");
const COMPOSE_FILE_PATH = path.join(
  REPO_ROOT,
  "infrastructure/compose/docker-compose.fixtures.yml",
);

async function findAvailableLoopbackPort(): Promise<number> {
  return await new Promise<number>((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      if (!addr || typeof addr === "string") {
        srv.close(() => reject(new Error("Failed to allocate loopback port")));
        return;
      }
      const { port } = addr;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

function makeDockerRunFactory(
  pair: BenchmarkFixturePair,
  variant: "vulnerable" | "secure",
  runId: string,
  sandboxManager: SandboxManager,
  dockerClient: DockerClient,
  runtimeMode: SandboxRuntimeMode,
  activeSandboxes: Set<string>,
  signal: AbortSignal,
): VerificationRunFactory {
  return async () => {
    const port = await findAvailableLoopbackPort();
    const runConfig: PermyxConfig = buildBenchmarkPermyxConfig(
      pair,
      variant,
      port,
      "/api/health",
    );

    const created = await sandboxManager.create({
      config: runConfig,
      composeFilePath: COMPOSE_FILE_PATH,
      runtimeMode,
      allowTrustedFixtureRunc: runtimeMode === "trusted-fixture-runc",
      fixtureName: `${pair.id}:${variant}`,
      startupTimeoutMs: 90_000,
    });
    activeSandboxes.add(created.id);

    let executor: ControlledHttpExecutor | undefined;
    let sessions: SessionManager | undefined;

    try {
      const readySandbox = await sandboxManager.start(created.id, signal);
      executor = new ControlledHttpExecutor(readySandbox, {
        defaultTimeoutMs: 10_000,
      });
      sessions = new SessionManager({ config: runConfig, executor });
      executor.setSessionProvider(sessions);
      await sessions.authenticateAll();

      const seeder = new ResourceSeeder(runConfig, executor);
      const { registry } = await seeder.seedAll();

      const aliceAll = registry.getByOwner(pair.resource, "alice");
      const aliceResource = aliceAll[0]!;
      const aliceControlResource = aliceAll[1]!;
      const bobResource = registry.getFirst(pair.resource, "bob")!;

      const resourceMappings: Record<string, MongoResourceMapping> = {
        [pair.resource]: {
          collection: pair.collection,
          idField: "_id",
          ownerField: pair.ownerField,
        },
      };

      const stateInspector = new MongoStateInspector({
        sandbox: readySandbox,
        composeFilePath: COMPOSE_FILE_PATH,
        client: dockerClient,
        resourceMappings,
      });

      return {
        runId,
        executor,
        aliceResource,
        aliceControlResource,
        bobResource,
        stateInspector,
        updatePayloads: pair.updatePayload
          ? { bobOnAlice: pair.updatePayload }
          : undefined,
        dispose: async () => {
          sessions?.clear();
          await executor?.dispose();
          activeSandboxes.delete(created.id);
          await sandboxManager.destroy(created.id);
        },
      };
    } catch (err) {
      sessions?.clear();
      await executor?.dispose().catch(() => {});
      activeSandboxes.delete(created.id);
      await sandboxManager.destroy(created.id).catch(() => {});
      throw err;
    }
  };
}

async function main(): Promise<void> {
  const startAll = Date.now();
  const dockerClient = new DockerClient();
  const sandboxManager = new SandboxManager(dockerClient);
  const activeSandboxes = new Set<string>();
  const abortController = new AbortController();

  const cleanupActive = async (reason: string) => {
    abortController.abort(new Error(reason));
    for (const id of [...activeSandboxes]) {
      activeSandboxes.delete(id);
      await sandboxManager.destroy(id).catch(() => {});
    }
  };

  const onSignal = (sig: string) => {
    process.stderr.write(`\n[permyx-docker-benchmark] Received ${sig}, cleaning up sandboxes...\n`);
    void cleanupActive(sig).finally(() => process.exit(130));
  };

  process.once("SIGINT", () => onSignal("SIGINT"));
  process.once("SIGTERM", () => onSignal("SIGTERM"));

  const requestedMode = process.env.PERMYX_RUNTIME_MODE as
    | SandboxRuntimeMode
    | undefined;
  const runtimeMode: SandboxRuntimeMode = requestedMode ?? "trusted-fixture-runc";

  const verifier = new DeterministicVerifier();
  const outcomes: BenchmarkCaseOutcome[] = [];

  try {
    for (const pair of BENCHMARK_FIXTURE_PAIRS) {
      for (const variant of ["vulnerable", "secure"] as const) {
        const expectedVerdict =
          variant === "vulnerable"
            ? pair.expectedVulnerableVerdict
            : pair.expectedSecureVerdict;
        const caseStart = Date.now();

        try {
          // NOTE: Expected labels are NEVER passed to DeterministicVerifier.
          const finding = await verifier.verifyRule(pair.accessRule, [
            makeDockerRunFactory(
              pair,
              variant,
              `${pair.id}-${variant}-r1`,
              sandboxManager,
              dockerClient,
              runtimeMode,
              activeSandboxes,
              abortController.signal,
            ),
            makeDockerRunFactory(
              pair,
              variant,
              `${pair.id}-${variant}-r2`,
              sandboxManager,
              dockerClient,
              runtimeMode,
              activeSandboxes,
              abortController.signal,
            ),
          ]);

          const durationMs = Date.now() - caseStart;
          outcomes.push({
            pairId: pair.id,
            variant,
            expectedVerdict,
            actualVerdict: finding.verdict,
            durationMs,
            runtimeMode,
            isolatedWithGvisor: runtimeMode === "gvisor",
          });
          process.stdout.write(
            `[benchmark] ${pair.id} (${variant}): verdict=${finding.verdict} expected=${expectedVerdict} (${durationMs}ms)\n`,
          );
        } catch (err) {
          const durationMs = Date.now() - caseStart;
          const message = err instanceof Error ? err.message : String(err);
          outcomes.push({
            pairId: pair.id,
            variant,
            expectedVerdict,
            actualVerdict: "INCONCLUSIVE",
            durationMs,
            runtimeMode,
            isolatedWithGvisor: runtimeMode === "gvisor",
            error: message,
          });
          process.stderr.write(
            `[benchmark] ${pair.id} (${variant}): ERROR -> INCONCLUSIVE (${message})\n`,
          );
        }
      }
    }
  } finally {
    await cleanupActive("shutdown");
  }

  const totalDurationMs = Date.now() - startAll;
  const metrics = computeBenchmarkMetrics(outcomes, totalDurationMs);

  process.stdout.write("\n=== Permyx Docker Benchmark Summary ===\n");
  process.stdout.write(
    `Runtime mode: ${runtimeMode} (${runtimeMode === "gvisor" ? "gVisor isolated" : "NOT production isolation; trusted local fixtures only"})\n`,
  );
  process.stdout.write(
    JSON.stringify(metrics, null, 2) + "\n",
  );

  if (!metrics.allMatchedExpected) {
    process.exitCode = 1;
  }
}

void main();
