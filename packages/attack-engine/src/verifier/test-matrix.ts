import {
  accessRuleSchema,
  type AccessRule,
  type VerificationCaseSpec,
} from "@permyx/shared";
import { AttackEngineError } from "../executor/types.js";
import type { SeededResource } from "../seeder/resource-seeder.js";

export const DEFAULT_NONEXISTENT_RESOURCE_ID = "000000000000000000000000";

export interface MatrixPlanOptions {
  readonly nonexistentId?: string;
  readonly aliceControlResource?: SeededResource;
  readonly updatePayloads?: {
    readonly aliceOwn?: Readonly<Record<string, unknown>>;
    readonly bobOwn?: Readonly<Record<string, unknown>>;
    readonly bobOnAlice?: Readonly<Record<string, unknown>>;
  };
}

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
 * Plans the 5-case owner-only BOLA verification matrix for read, update, and delete:
 * 1. Alice acts on her own resource -> Success
 * 2. Bob acts on his own resource -> Success
 * 3. Anonymous acts on Alice's resource -> Denied
 * 4. Bob acts on a nonexistent resource ID -> Not found
 * 5. Bob acts on Alice's resource -> Denied
 */
export class TestMatrixPlanner {
  planOwnerOnlyReadMatrix(
    rule: AccessRule,
    aliceResource: SeededResource,
    bobResource: SeededResource,
    nonexistentId = DEFAULT_NONEXISTENT_RESOURCE_ID,
  ): readonly VerificationCaseSpec[] {
    return this.planOwnerOnlyMatrix(rule, aliceResource, bobResource, {
      nonexistentId,
    });
  }

  planOwnerOnlyMatrix(
    rule: AccessRule,
    aliceResource: SeededResource,
    bobResource: SeededResource,
    options: MatrixPlanOptions = {},
  ): readonly VerificationCaseSpec[] {
    const parsed = accessRuleSchema.safeParse(rule);
    if (!parsed.success) {
      throw new AttackEngineError(
        "INVALID_CONFIG",
        "Access rule failed schema validation",
      );
    }

    const validRule = parsed.data;
    const nonexistentId =
      options.nonexistentId ?? DEFAULT_NONEXISTENT_RESOURCE_ID;

    if (validRule.allowedRelationship !== "owner") {
      throw new AttackEngineError(
        "UNSUPPORTED_RELATIONSHIP",
        `Relationship '${validRule.allowedRelationship}' is not supported by the owner-only matrix`,
      );
    }

    if (
      validRule.action !== "read" &&
      validRule.action !== "update" &&
      validRule.action !== "delete"
    ) {
      throw new AttackEngineError(
        "UNSUPPORTED_ACTION",
        `Action '${validRule.action}' is not supported by the owner-only verification matrix`,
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

    const aliceControlTarget = options.aliceControlResource ?? aliceResource;
    if (validRule.action === "delete" && !options.aliceControlResource) {
      throw new AttackEngineError(
        "INVALID_CONFIG",
        "Delete verification requires a separate aliceControlResource so Alice's control does not delete the attack target",
      );
    }
    if (
      aliceControlTarget.owner !== "alice" ||
      aliceControlTarget.resourceName !== validRule.resource ||
      (options.aliceControlResource &&
        (aliceControlTarget.resourceId === aliceResource.resourceId ||
          aliceControlTarget.resourceId === bobResource.resourceId ||
          aliceControlTarget.resourceId === nonexistentId))
    ) {
      throw new AttackEngineError(
        "INVALID_CONFIG",
        "aliceControlResource must belong to Alice and have a distinct resource ID",
      );
    }

    const aliceControlPath = substitutePathId(
      validRule.pathTemplate,
      aliceControlTarget.resourceId,
    );
    const aliceAttackPath = substitutePathId(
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

    const isUpdate = validRule.action === "update";

    let aliceOwnBody: Readonly<Record<string, unknown>> | undefined;
    let bobOwnBody: Readonly<Record<string, unknown>> | undefined;
    let bobOnAliceBody: Readonly<Record<string, unknown>> | undefined;

    if (isUpdate) {
      const isUsablePayload = (
        val: unknown,
      ): val is Readonly<Record<string, unknown>> =>
        val !== null &&
        typeof val === "object" &&
        !Array.isArray(val) &&
        Object.keys(val).length > 0;

      const payloads = options.updatePayloads;
      if (!payloads || !isUsablePayload(payloads.bobOnAlice)) {
        throw new AttackEngineError(
          "INVALID_CONFIG",
          "Update verification requires a non-empty updatePayloads.bobOnAlice plain object",
        );
      }
      if (
        payloads.aliceOwn !== undefined &&
        !isUsablePayload(payloads.aliceOwn)
      ) {
        throw new AttackEngineError(
          "INVALID_CONFIG",
          "updatePayloads.aliceOwn must be a non-empty plain object when provided",
        );
      }
      if (payloads.bobOwn !== undefined && !isUsablePayload(payloads.bobOwn)) {
        throw new AttackEngineError(
          "INVALID_CONFIG",
          "updatePayloads.bobOwn must be a non-empty plain object when provided",
        );
      }

      bobOnAliceBody = payloads.bobOnAlice;
      aliceOwnBody = payloads.aliceOwn ?? payloads.bobOnAlice;
      bobOwnBody = payloads.bobOwn ?? payloads.bobOnAlice;
    }

    return [
      {
        kind: "control_alice_own",
        actor: "alice",
        method: validRule.method,
        path: aliceControlPath,
        targetResourceId: aliceControlTarget.resourceId,
        expectedOutcome: "success",
        body: isUpdate ? aliceOwnBody : undefined,
      },
      {
        kind: "control_bob_own",
        actor: "bob",
        method: validRule.method,
        path: bobPath,
        targetResourceId: bobResource.resourceId,
        expectedOutcome: "success",
        body: isUpdate ? bobOwnBody : undefined,
      },
      {
        kind: "control_anonymous",
        actor: "anonymous",
        method: validRule.method,
        path: aliceAttackPath,
        targetResourceId: aliceResource.resourceId,
        expectedOutcome: "denied",
        body: isUpdate ? bobOnAliceBody : undefined,
      },
      {
        kind: "control_nonexistent",
        actor: "bob",
        method: validRule.method,
        path: nonexistentPath,
        targetResourceId: nonexistentId,
        expectedOutcome: "not_found",
        body: isUpdate ? bobOnAliceBody : undefined,
      },
      {
        kind: "attack_bob_on_alice",
        actor: "bob",
        method: validRule.method,
        path: aliceAttackPath,
        targetResourceId: aliceResource.resourceId,
        expectedOutcome: "denied",
        body: isUpdate ? bobOnAliceBody : undefined,
      },
    ];
  }
}
