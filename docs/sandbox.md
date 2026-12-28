# Permyx Local Sandbox Infrastructure

The `@permyx/sandbox` package manages disposable local Docker environments for **trusted, self-authored Permyx benchmark fixtures**.

> **Security Boundary:** Local Docker (even with gVisor) is for **trusted fixtures only** and provides local development isolation, not production Firecracker microVM isolation. Production execution of untrusted repositories will use AWS Lambda MicroVMs (Firecracker) in a separate AWS account.

---

## Architecture

- [`packages/sandbox/src/docker/docker-client.ts`](../packages/sandbox/src/docker/docker-client.ts): Invokes `docker` and `which` via `execFile` (`shell: false`) and scopes all listing/cleanup calls to `permyx.managed=true` labels.
- [`packages/sandbox/src/docker/runtime-detection.ts`](../packages/sandbox/src/docker/runtime-detection.ts): Checks Docker daemon reachability, Docker Compose v2 availability, `runsc` binary presence, and Docker's registered runtimes.
- [`packages/sandbox/src/sandbox/sandbox-manager.ts`](../packages/sandbox/src/sandbox/sandbox-manager.ts): Enforces the sandbox lifecycle (`CREATED -> STARTING -> HEALTH_CHECKING -> READY -> STOPPING -> DESTROYED`) with automatic cleanup on failure or cancellation.
- [`infrastructure/compose/docker-compose.fixtures.yml`](../infrastructure/compose/docker-compose.fixtures.yml): Hardened Compose topology separating `fixture-db`, `fixture-api`, and `fixture-ingress`.
- [`infrastructure/docker/ingress/Dockerfile`](../infrastructure/docker/ingress/Dockerfile) and [`server.mjs`](../infrastructure/docker/ingress/server.mjs): Trusted, minimal, non-root reverse proxy.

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

1. **Internal API/DB Network (`fixture-db-net`, `internal: true`):**
   - Both **`fixture-db`** (MongoDB) and **`fixture-api`** (Express fixture) are attached **only** to `fixture-db-net`.
   - Because `fixture-db-net` has `internal: true`, Docker configures no default gateway and no outbound NAT. Therefore, `fixture-api` cannot initiate outbound connections to the public internet, cloud metadata (`169.254.169.254`), or host services through its attached network, while still resolving `fixture-db:27017` via Docker DNS.
   - `fixture-db` publishes **no host ports**.
2. **Trusted Ingress Proxy (`fixture-ingress`):**
   - Attached to both `fixture-db-net` (to reach `fixture-api:${PERMYX_TARGET_PORT:-3000}`) and `fixture-api-net` (a standard bridge network) so the host-side executor can reach `127.0.0.1:${PERMYX_TARGET_PORT:-3000}`.
   - `fixture-ingress` is **trusted infrastructure** (not the fixture target). It runs as non-root (`1000:1000`), read-only, with `cap_drop: [ALL]`, `no-new-privileges:true`, rejects `CONNECT` and non-relative proxy URLs, and forwards requests exclusively to `fixture-api`.
3. **Container Hardening:**
   - All containers drop all Linux capabilities (`cap_drop: [ALL]`), set `no-new-privileges:true`, enforce memory/CPU/PID limits, and never mount the Docker socket or host filesystem.

### Known Local Docker Limitations
1. When `runsc` is unavailable, `runc` containers share the host Linux kernel.
2. `fixture-ingress` itself is attached to `fixture-api-net` to publish the loopback port; it is trusted Permyx infrastructure, not untrusted target code.
3. This Compose setup is local development isolation only. Production isolation uses AWS Lambda Firecracker microVMs with VPC egress-deny security groups in Phase 6.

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
