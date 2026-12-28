import type { DockerClient } from "../docker/docker-client.js";

export interface CleanupOptions {
  readonly sandboxId: string;
  readonly projectName: string;
  readonly composeFilePath?: string;
}

/**
 * Idempotently tears down all Permyx-owned containers and networks
 * belonging to `sandboxId`. Never touches unrelated Docker resources.
 */
export async function cleanupSandboxResources(
  client: DockerClient,
  options: CleanupOptions,
): Promise<void> {
  if (options.composeFilePath) {
    await client.composeDown({
      composeFilePath: options.composeFilePath,
      projectName: options.projectName,
    });
  }

  const remainingContainers = await client.listPermyxContainers(
    options.sandboxId,
  );
  await client.removePermyxContainers(remainingContainers);

  const remainingNetworks = await client.listPermyxNetworks(options.sandboxId);
  await client.removePermyxNetworks(remainingNetworks);
}

