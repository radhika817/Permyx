import { readFile } from "node:fs/promises";
import { isNode, isPair, parseDocument, visit } from "yaml";
import { ZodError } from "zod";
import { permyxConfigSchema, type PermyxConfig } from "./schema.js";

/**
 * Sanitized validation error item. Never includes raw secret values.
 */
export interface ConfigValidationError {
  readonly path: string;
  readonly message: string;
  readonly code: string;
}

export type ConfigParseResult =
  | { readonly success: true; readonly data: PermyxConfig }
  | {
      readonly success: false;
      readonly errors: readonly ConfigValidationError[];
    };

const SENSITIVE_KEY_PATTERN =
  /(password|secret|token|key|credential|auth|cookie)/i;

/**
 * Checks whether a YAML AST contains any explicit or custom tags (e.g. `!!js/function`, `!custom`).
 */
function findDisallowedTags(doc: ReturnType<typeof parseDocument>): string[] {
  const disallowed: string[] = [];

  visit(doc, (_key, node) => {
    if (isNode(node) && node.tag) {
      disallowed.push(node.tag);
    } else if (isPair(node)) {
      if (isNode(node.key) && node.key.tag) {
        disallowed.push(node.key.tag);
      }
      if (isNode(node.value) && node.value.tag) {
        disallowed.push(node.value.tag);
      }
    }
  });

  return disallowed;
}

/**
 * Sanitizes Zod error messages so sensitive values are never leaked.
 */
function formatZodIssues(error: ZodError): ConfigValidationError[] {
  return error.issues.map((issue) => {
    const path = issue.path.length > 0 ? issue.path.join(".") : "<root>";
    const isSensitivePath = SENSITIVE_KEY_PATTERN.test(path);

    let message = issue.message;
    if (isSensitivePath && issue.code === "invalid_type") {
      message = `Invalid type for sensitive field '${path}'`;
    }

    return {
      path,
      message,
      code: issue.code,
    };
  });
}

/**
 * Safely parses a YAML string using YAML 1.2 Core Schema with custom tags disabled,
 * then validates the resulting object against `permyxConfigSchema`.
 *
 * Configuration strings are treated strictly as inert data and never evaluated.
 */
export function parsePermyxConfig(yamlContent: string): ConfigParseResult {
  if (yamlContent.trim().length === 0) {
    return {
      success: false,
      errors: [
        {
          path: "<root>",
          message: "Configuration file is empty",
          code: "empty_config",
        },
      ],
    };
  }

  const doc = parseDocument(yamlContent, {
    schema: "core",
    customTags: [],
    strict: true,
    uniqueKeys: true,
  });

  if (doc.errors.length > 0) {
    return {
      success: false,
      errors: doc.errors.map((err) => ({
        path: "<yaml>",
        message: `YAML syntax error${err.linePos ? ` at line ${err.linePos[0].line}` : ""}: ${err.message.split("\n")[0] ?? "Invalid YAML"}`,
        code: "yaml_syntax_error",
      })),
    };
  }

  const disallowedTags = findDisallowedTags(doc);
  if (disallowedTags.length > 0) {
    return {
      success: false,
      errors: [
        {
          path: "<yaml>",
          message: `Disallowed YAML tag(s) detected: ${disallowedTags.join(", ")}`,
          code: "disallowed_yaml_tag",
        },
      ],
    };
  }

  let parsed: unknown;
  try {
    parsed = doc.toJS();
  } catch {
    return {
      success: false,
      errors: [
        {
          path: "<yaml>",
          message: "Failed to convert YAML document to plain data",
          code: "yaml_conversion_error",
        },
      ],
    };
  }

  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    return {
      success: false,
      errors: [
        {
          path: "<root>",
          message: "Configuration root must be a YAML mapping/object",
          code: "invalid_root_type",
        },
      ],
    };
  }

  const validation = permyxConfigSchema.safeParse(parsed);
  if (!validation.success) {
    return {
      success: false,
      errors: formatZodIssues(validation.error),
    };
  }

  return {
    success: true,
    data: validation.data,
  };
}

/**
 * Reads a `permyx.yaml` file from disk and validates it.
 */
export async function parsePermyxConfigFile(
  filePath: string,
): Promise<ConfigParseResult> {
  const content = await readFile(filePath, "utf8");
  return parsePermyxConfig(content);
}

