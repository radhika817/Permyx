import type { IdentityConfig } from "@permyx/shared";
import { AttackEngineError } from "../executor/types.js";

const PLACEHOLDER_REGEX = /\{\{([^{}]*)\}\}/g;

function resolveIdentityPlaceholder(
  name: string,
  identity: IdentityConfig,
): string {
  switch (name) {
    case "email":
      return identity.email;
    case "password":
      return identity.password;
    case "name":
      if (identity.name === undefined) {
        throw new AttackEngineError(
          "AUTH_TEMPLATE_ERROR",
          "Template references '{{name}}', but identity 'name' is not configured",
        );
      }
      return identity.name;
    case "role":
      if (identity.role === undefined) {
        throw new AttackEngineError(
          "AUTH_TEMPLATE_ERROR",
          "Template references '{{role}}', but identity 'role' is not configured",
        );
      }
      return identity.role;
    default:
      throw new AttackEngineError(
        "AUTH_TEMPLATE_ERROR",
        `Unsupported identity template placeholder '{{${name}}}'`,
      );
  }
}

function substituteString(input: string, identity: IdentityConfig): string {
  return input.replace(PLACEHOLDER_REGEX, (_full, rawKey: string) => {
    const key = rawKey.trim();
    return resolveIdentityPlaceholder(key, identity);
  });
}

/**
 * Safely substitutes `{{email}}`, `{{password}}`, `{{name}}`, and `{{role}}`
 * placeholders into a cloned copy of `template` without mutating the original
 * or evaluating expressions.
 */
export function substituteIdentityTemplate(
  template: unknown,
  identity: IdentityConfig,
): unknown {
  if (typeof template === "string") {
    return substituteString(template, identity);
  }

  if (Array.isArray(template)) {
    return template.map((item) => substituteIdentityTemplate(item, identity));
  }

  if (template !== null && typeof template === "object") {
    const cloned: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(
      template as Record<string, unknown>,
    )) {
      cloned[key] = substituteIdentityTemplate(value, identity);
    }
    return cloned;
  }

  return template;
}

