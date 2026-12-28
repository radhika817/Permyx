# Permyx Local Sandbox Infrastructure

The `@permyx/sandbox` package manages disposable local Docker environments for **trusted, self-authored Permyx benchmark fixtures**.

> **Security Boundary:** Local Docker (even with gVisor) is for **trusted fixtures only**. Production execution of untrusted repositories will use AWS Lambda MicroVMs (Firecracker) in a separate AWS account.

---

## Architecture

- [`packages/sandbox/src/docker/docker-client.ts`](../packages/sandbox/src/docker/docker-client.ts): Invokes `docker` and `which` via `execFile` (`shell: false`) and scopes all listing/cleanup calls to `permyx.managed=true` labels.
- [`packages/sandbox/src/docker/runtime-detection.ts`](../packages/sandbox/src/docker/runtime-detection.ts): Checks Docker daemon reachability, Docker Compose v2 availability, `runsc` binary presence, and Docker's registered runtimes.
- [`packages/sandbox/src/sandbox/sandbox-manager.ts`](../packages/sandbox/src/sandbox/sandbox-manager.ts): Enforces the sandbox lifecycle (`CREATED -> STARTING -> HEALTH_CHECKING -> READY -> STOPPING -> DESTROYED`) with automatic cleanup on failure or cancellation.
- [`infrastructure/compose/docker-compose.fixtures.yml`](../infrastructure/compose/docker-compose.fixtures.yml) and [`infrastructure/docker/fixtures/Dockerfile`](../infrastructure/docker/fixtures/Dockerfile): Hardened container definitions for Express + MongoDB fixtures.

---

## gVisor (`runsc`) vs. `runc`

- **`gvisor` mode:** Requires `runsc` installed in `PATH` and registered in Docker. Permyx **never** silently falls back from `gvisor` to `runc`; if `runsc` is missing, `resolveRuntimePolicy` fails with `GVISOR_UNAVAILABLE`.
- **`trusted-fixture-runc` mode:** Uses ordinary `runc` containers and requires explicit `allowTrustedFixtureRunc: true` opt-in. `runc` shares the host Linux kernel and does **not** provide gVisor syscall/kernel isolation.

Check your local host with:

```bash
pnpm exec permyx sandbox doctor
```

---

## Network & Container Isolation

In [`docker-compose.fixtures.yml`](../infrastructure/compose/docker-compose.fixtures.yml):
- **MongoDB (`fixture-db`)** is attached only to `fixture-db-net` (`internal: true`) and publishes **no host ports**.
- **Fixture API (`fixture-api`)** publishes only `127.0.0.1:${PERMYX_TARGET_PORT:-3000}` on localhost.
- Containers run as non-root (`node`, UID/GID `1000`), drop all Linux capabilities (`cap_drop: [ALL]`), enable `no-new-privileges:true`, enforce memory/CPU/PID limits, mount `fixture-api` root filesystem read-only with a `noexec,nosuid` `/tmp` tmpfs, and never mount the Docker socket.

### Known Local Docker Limitations
1. `fixture-api-net` is a standard bridge network so the host-side executor can reach `127.0.0.1:PORT`. Unless host firewall/egress rules are added, a container on a non-`internal` Docker bridge network can attempt outbound connections.
2. Without `runsc`, `runc` containers share the host kernel.
3. Full network egress denial and kernel-per-run isolation are deferred to the AWS Lambda Firecracker microVM sandbox in Phase 6.

---

## Lifecycle & Cleanup

- Every sandbox gets a unique ID (`permyx-sbx-...`) and Compose project (`permyx_sbx_<id>`).
- Health checks poll container status until `healthy` or `running`, bounded by `startupTimeoutMs`.
- Failures at any stage, or cancellation via `AbortSignal`, trigger `cleanupSandboxResources`, which runs `docker compose down --volumes --remove-orphans` and removes any remaining containers/networks labeled `permyx.managed=true` and `permyx.sandbox_id=<id>`.
- Cleanup is idempotent and never touches unrelated Docker resources.

List active Permyx-managed resources with:

```bash
pnpm exec permyx sandbox list
```

