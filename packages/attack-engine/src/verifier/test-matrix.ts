import {
  accessRuleSchema,
  type AccessRule,
  type VerificationCaseSpec,
} from "@permyx/shared";
import { AttackEngineError } from "../executor/types.js";
import type { SeededResource } from "../seeder/resource-seeder.js";

export const DEFAULT_NONEXISTENT_RESOURCE_ID = "000000000000000000000000";

function substitutePathId(pathTemplate: string, resourceId: string): string {
  if (!pathTemplate.includes(":id")) {
    throw new AttackEngineError(
      "INVALID_CONFIG",
      `Access rule pathTemplate '${pathTemplate}' must contain ':id' placeholder`,
    );
  }
  return pathTemplate.replaceAll(":id", encodeURIComponent(resourceId));
}

/**
 * Plans the 5-case owner-only BOLA verification matrix from the Permyx system design:
 * 1. Alice accesses her own resource -> Success
 * 2. Bob accesses his own resource -> Success
 * 3. Anonymous accesses Alice's resource -> Denied
 * 4. Bob accesses a nonexistent resource ID -> Not found
 * 5. Bob accesses Alice's resource -> Denied
 */
export class TestMatrixPlanner {
  planOwnerOnlyReadMatrix(
    rule: AccessRule,
    aliceResource: SeededResource,
    bobResource: SeededResource,
    nonexistentId = DEFAULT_NONEXISTENT_RESOURCE_ID,
  ): readonly VerificationCaseSpec[] {
    const parsed = accessRuleSchema.safeParse(rule);
    if (!parsed.success) {
      throw new AttackEngineError(
        "INVALID_CONFIG",
        "Access rule failed schema validation",
      );
    }

    const validRule = parsed.data;

    if (validRule.allowedRelationship !== "owner") {
      throw new AttackEngineError(
        "UNSUPPORTED_RELATIONSHIP",
        `Relationship '${validRule.allowedRelationship}' is not supported by the owner-only matrix`,
      );
    }

    if (validRule.action !== "read") {
      throw new AttackEngineError(
        "UNSUPPORTED_ACTION",
        `Action '${validRule.action}' is not supported by the read-verification matrix`,
      );
    }

    if (
      aliceResource.owner !== "alice" ||
      bobResource.owner !== "bob" ||
      aliceResource.resourceName !== validRule.resource ||
      bobResource.resourceName !== validRule.resource
    ) {
      throw new AttackEngineError(
        "INVALID_CONFIG",
        "Seeded resources do not match rule resource or expected Alice/Bob ownership",
      );
    }

    if (aliceResource.resourceId === bobResource.resourceId) {
      throw new AttackEngineError(
        "INVALID_CONFIG",
        "Alice and Bob resources must not share the same resource ID",
      );
    }

    if (
      nonexistentId.trim().length === 0 ||
      nonexistentId === aliceResource.resourceId ||
      nonexistentId === bobResource.resourceId
    ) {
      throw new AttackEngineError(
        "INVALID_CONFIG",
        "Nonexistent resource ID must be non-empty and distinct from Alice and Bob resource IDs",
      );
    }

    const alicePath = substitutePathId(
      validRule.pathTemplate,
      aliceResource.resourceId,
    );
    const bobPath = substitutePathId(
      validRule.pathTemplate,
      bobResource.resourceId,
    );
    const nonexistentPath = substitutePathId(
      validRule.pathTemplate,
      nonexistentId,
    );

    return [
      {
        kind: "control_alice_own",
        actor: "alice",
        method: validRule.method,
        path: alicePath,
        targetResourceId: aliceResource.resourceId,
        expectedOutcome: "success",
      },
      {
        kind: "control_bob_own",
        actor: "bob",
        method: validRule.method,
        path: bobPath,
        targetResourceId: bobResource.resourceId,
        expectedOutcome: "success",
      },
      {
        kind: "control_anonymous",
        actor: "anonymous",
        method: validRule.method,
        path: alicePath,
        targetResourceId: aliceResource.resourceId,
        expectedOutcome: "denied",
      },
      {
        kind: "control_nonexistent",
        actor: "bob",
        method: validRule.method,
        path: nonexistentPath,
        targetResourceId: nonexistentId,
        expectedOutcome: "not_found",
      },
      {
        kind: "attack_bob_on_alice",
        actor: "bob",
        method: validRule.method,
        path: alicePath,
        targetResourceId: aliceResource.resourceId,
        expectedOutcome: "denied",
      },
    ];
  }
}

