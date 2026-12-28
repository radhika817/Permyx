import { readFile, stat } from "node:fs/promises";
import {
  isAlias,
  isNode,
  isPair,
  isScalar,
  parseDocument,
  visit,
} from "yaml";
import { ZodError } from "zod";
import { permyxConfigSchema, type PermyxConfig } from "./schema.js";

/**
 * Maximum allowed configuration file size (1 MiB).
 */
export const MAX_CONFIG_FILE_BYTES = 1_048_576;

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
  /(password|secret|token|key|credential|authorization|auth|cookie)/i;

const DANGEROUS_OBJECT_KEYS = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

interface AstInspectionResult {
  readonly disallowedTags: string[];
  readonly hasAnchors: boolean;
  readonly hasAliases: boolean;
  readonly dangerousKeys: string[];
}

/**
 * Inspects the YAML AST before JS conversion to reject custom tags,
 * YAML anchors/aliases, and prototype-polluting keys.
 */
function inspectYamlAst(doc: ReturnType<typeof parseDocument>): AstInspectionResult {
  const disallowedTags: string[] = [];
  const dangerousKeys: string[] = [];
  let hasAnchors = false;
  let hasAliases = false;

  visit(doc, (_key, node) => {
    if (isAlias(node)) {
      hasAliases = true;
    }

    if (isNode(node)) {
      if (node.tag) {
        disallowedTags.push(node.tag);
      }
      if (
        "anchor" in node &&
        typeof node.anchor === "string" &&
        node.anchor.length > 0
      ) {
        hasAnchors = true;
      }
    }

    if (isPair(node)) {
      if (isNode(node.key)) {
        if (node.key.tag) {
          disallowedTags.push(node.key.tag);
        }
        if (
          "anchor" in node.key &&
          typeof node.key.anchor === "string" &&
          node.key.anchor.length > 0
        ) {
          hasAnchors = true;
        }
        if (isScalar(node.key)) {
          const keyName = String(node.key.value);
          if (DANGEROUS_OBJECT_KEYS.has(keyName)) {
            dangerousKeys.push(keyName);
          }
        }
      }

      if (isAlias(node.value)) {
        hasAliases = true;
      }
      if (isNode(node.value)) {
        if (node.value.tag) {
          disallowedTags.push(node.value.tag);
        }
        if (
          "anchor" in node.value &&
          typeof node.value.anchor === "string" &&
          node.value.anchor.length > 0
        ) {
          hasAnchors = true;
        }
      }
    }
  });

  return { disallowedTags, hasAnchors, hasAliases, dangerousKeys };
}

/**
 * Recursively checks a converted JS value for dangerous own property names.
 */
function findDangerousObjectKeys(
  value: unknown,
  currentPath = "<root>",
  found: string[] = [],
): string[] {
  if (Array.isArray(value)) {
    value.forEach((item, index) => {
      findDangerousObjectKeys(item, `${currentPath}.${index}`, found);
    });
    return found;
  }

  if (value !== null && typeof value === "object") {
    for (const key of Object.getOwnPropertyNames(value)) {
      const nextPath =
        currentPath === "<root>" ? key : `${currentPath}.${key}`;
      if (DANGEROUS_OBJECT_KEYS.has(key)) {
        found.push(nextPath);
      }
      const record = value as Record<string, unknown>;
      findDangerousObjectKeys(record[key], nextPath, found);
    }
  }

  return found;
}

/**
 * Sanitizes Zod error messages so sensitive values are never leaked
 * across any error code or nested/array path.
 */
function formatZodIssues(error: ZodError): ConfigValidationError[] {
  return error.issues.map((issue) => {
    const path = issue.path.length > 0 ? issue.path.join(".") : "<root>";
    const isSensitivePath = SENSITIVE_KEY_PATTERN.test(path);

    if (isSensitivePath) {
      let message: string;
      switch (issue.code) {
        case "invalid_type":
          message = `Invalid type for sensitive field '${path}'`;
          break;
        case "invalid_enum_value":
        case "invalid_literal":
          message = `Invalid value for sensitive field '${path}'`;
          break;
        default:
          message = `Validation failed for sensitive field '${path}'`;
          break;
      }

      return {
        path,
        message,
        code: issue.code,
      };
    }

    const sanitizedMessage = issue.message.replace(/,\s*received\s+.+$/i, "");

    return {
      path,
      message: sanitizedMessage,
      code: issue.code,
    };
  });
}

/**
 * Safely parses a YAML string using YAML 1.2 Core Schema with custom tags
 * and aliases disabled, then validates the resulting object against `permyxConfigSchema`.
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
        message: `YAML syntax error${err.linePos ? ` at line ${err.linePos[0].line}, column ${err.linePos[0].col}` : ""} (${err.code})`,
        code: "yaml_syntax_error",
      })),
    };
  }

  const astCheck = inspectYamlAst(doc);

  if (astCheck.disallowedTags.length > 0) {
    return {
      success: false,
      errors: [
        {
          path: "<yaml>",
          message: `Disallowed YAML tag(s) detected: ${astCheck.disallowedTags.join(", ")}`,
          code: "disallowed_yaml_tag",
        },
      ],
    };
  }

  if (astCheck.hasAnchors || astCheck.hasAliases) {
    return {
      success: false,
      errors: [
        {
          path: "<yaml>",
          message: "YAML anchors and aliases are disabled in permyx.yaml",
          code: "disallowed_yaml_alias",
        },
      ],
    };
  }

  if (astCheck.dangerousKeys.length > 0) {
    return {
      success: false,
      errors: [
        {
          path: "<yaml>",
          message: `Disallowed object key(s) detected: ${astCheck.dangerousKeys.join(", ")}`,
          code: "dangerous_key",
        },
      ],
    };
  }

  let parsed: unknown;
  try {
    parsed = doc.toJS({ maxAliasCount: 0 });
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

  const dangerousPaths = findDangerousObjectKeys(parsed);
  if (dangerousPaths.length > 0) {
    return {
      success: false,
      errors: dangerousPaths.map((dangerousPath) => ({
        path: dangerousPath,
        message: `Disallowed object key at '${dangerousPath}'`,
        code: "dangerous_key",
      })),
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
 * Safely checks metadata (`stat`) and reads a `permyx.yaml` file from disk,
 * enforcing regular-file and 1 MiB size limits before parsing.
 */
export async function parsePermyxConfigFile(
  filePath: string,
): Promise<ConfigParseResult> {
  let fileStat;
  try {
    fileStat = await stat(filePath);
  } catch (err) {
    const code =
      err instanceof Error && "code" in err ? String(err.code) : "STAT_ERROR";
    if (code === "ENOENT") {
      return {
        success: false,
        errors: [
          {
            path: "<file>",
            message: "Configuration file not found",
            code: "file_not_found",
          },
        ],
      };
    }
    if (code === "EACCES" || code === "EPERM") {
      return {
        success: false,
        errors: [
          {
            path: "<file>",
            message: "Permission denied reading configuration file",
            code: "file_permission_denied",
          },
        ],
      };
    }
    return {
      success: false,
      errors: [
        {
          path: "<file>",
          message: `Unable to inspect configuration file (${code})`,
          code: "file_stat_error",
        },
      ],
    };
  }

  if (!fileStat.isFile()) {
    return {
      success: false,
      errors: [
        {
          path: "<file>",
          message: "Configuration path must point to a regular file",
          code: "not_a_file",
        },
      ],
    };
  }

  if (fileStat.size > MAX_CONFIG_FILE_BYTES) {
    return {
      success: false,
      errors: [
        {
          path: "<file>",
          message: `Configuration file exceeds maximum allowed size of ${MAX_CONFIG_FILE_BYTES} bytes (1 MiB)`,
          code: "file_too_large",
        },
      ],
    };
  }

  try {
    const content = await readFile(filePath, "utf8");
    return parsePermyxConfig(content);
  } catch (err) {
    const code =
      err instanceof Error && "code" in err ? String(err.code) : "READ_ERROR";
    return {
      success: false,
      errors: [
        {
          path: "<file>",
          message: `Unable to read configuration file (${code})`,
          code: "file_read_error",
        },
      ],
    };
  }
}
