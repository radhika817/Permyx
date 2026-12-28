import { z } from "zod";

/**
 * Maximum allowed health-check timeout (5 minutes in milliseconds).
 */
export const MAX_HEALTH_CHECK_TIMEOUT_MS = 300_000;

/**
 * Supported HTTP methods for target endpoints.
 */
export const httpMethodSchema = z.enum([
  "GET",
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
  "HEAD",
  "OPTIONS",
]);

/**
 * HTTP token character class per RFC 9110 (tchar).
 */
const HTTP_TOKEN_REGEX = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

/**
 * Safe dot-separated property path (e.g. `token` or `data.accessToken`).
 */
const SAFE_DOT_PATH_REGEX = /^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$/;

const DANGEROUS_PATH_SEGMENTS = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

/**
 * Relative API path starting with `/` (rejects absolute URLs, protocol-relative URLs,
 * backslashes, control characters, query strings, fragments, malformed percent-encoding,
 * and raw or encoded path traversal).
 */
export const relativePathSchema = z
  .string()
  .min(1, "Path must not be empty")
  .refine((val) => val.startsWith("/"), {
    message: "Path must be a relative API path starting with '/'",
  })
  .refine((val) => !val.startsWith("//"), {
    message: "Protocol-relative paths ('//') are not allowed",
  })
  .refine((val) => !val.includes("://"), {
    message: "Full URLs are not allowed; use a relative path",
  })
  .refine((val) => !val.includes("\\"), {
    message: "Backslashes ('\\') are not allowed in paths",
  })
  .refine((val) => !/[\x00-\x1f\x7f\s]/.test(val), {
    message: "Path must not contain whitespace or control characters",
  })
  .refine((val) => !val.includes("?"), {
    message: "Query strings ('?') are not allowed in configured endpoint paths",
  })
  .refine((val) => !val.includes("#"), {
    message: "URL fragments ('#') are not allowed in paths",
  })
  .refine(
    (val) => {
      try {
        decodeURIComponent(val);
        return true;
      } catch {
        return false;
      }
    },
    {
      message: "Path contains malformed percent-encoding",
    },
  )
  .refine(
    (val) => {
      let decoded: string;
      try {
        decoded = decodeURIComponent(val);
      } catch {
        return false;
      }
      if (decoded.includes("\\") || /[\x00-\x1f\x7f]/.test(decoded)) {
        return false;
      }
      if (decoded.startsWith("//")) {
        return false;
      }
      const rawSegments = val.split("/");
      const decodedSegments = decoded.split("/");
      return (
        !rawSegments.includes("..") &&
        !rawSegments.includes(".") &&
        !decodedSegments.includes("..") &&
        !decodedSegments.includes(".")
      );
    },
    {
      message: "Path traversal segments ('.', '..', or encoded variants) are not allowed",
    },
  );

/**
 * Non-empty command string (treated strictly as inert configuration data).
 */
export const nonEmptyCommandSchema = z
  .string()
  .refine((val) => val.trim().length > 0, {
    message: "Command must not be empty or whitespace-only",
  });

export const targetMetadataSchema = z
  .object({
    name: z.string().trim().min(1, "Target name must not be empty").max(100),
    version: z
      .string()
      .trim()
      .min(1, "Target version must not be empty")
      .max(50),
    port: z
      .number()
      .int("Port must be an integer")
      .min(1, "Port must be between 1 and 65535")
      .max(65535, "Port must be between 1 and 65535"),
  })
  .strict();

export const setupConfigSchema = z
  .object({
    installCommand: nonEmptyCommandSchema,
    startCommand: nonEmptyCommandSchema,
  })
  .strict();

export const healthCheckConfigSchema = z
  .object({
    method: httpMethodSchema,
    path: relativePathSchema,
    timeoutMs: z
      .number()
      .int("timeoutMs must be an integer")
      .min(1, "timeoutMs must be a positive integer")
      .max(
        MAX_HEALTH_CHECK_TIMEOUT_MS,
        `timeoutMs must not exceed ${MAX_HEALTH_CHECK_TIMEOUT_MS}ms`,
      ),
    expectedStatus: z
      .number()
      .int("expectedStatus must be an integer")
      .min(100, "expectedStatus must be a valid HTTP status code (100-599)")
      .max(599, "expectedStatus must be a valid HTTP status code (100-599)")
      .optional(),
  })
  .strict();

export const payloadTemplateSchema = z
  .record(z.string(), z.unknown())
  .refine((obj) => Object.keys(obj).length > 0, {
    message: "Payload template must define at least one field",
  });

export const tokenExtractionSchema = z
  .object({
    source: z.enum(["body", "header", "cookie"]),
    path: z
      .string()
      .trim()
      .min(1, "Token extraction path must not be empty")
      .refine((val) => SAFE_DOT_PATH_REGEX.test(val), {
        message:
          "Token extraction path must consist of dot-separated property identifiers",
      })
      .refine(
        (val) =>
          val
            .split(".")
            .every((segment) => !DANGEROUS_PATH_SEGMENTS.has(segment)),
        {
          message:
            "Token extraction path must not contain '__proto__', 'constructor', or 'prototype'",
        },
      ),
    headerName: z
      .string()
      .trim()
      .min(1, "headerName must not be empty")
      .refine((val) => HTTP_TOKEN_REGEX.test(val), {
        message: "headerName must be a valid HTTP header token",
      })
      .optional(),
    scheme: z
      .string()
      .trim()
      .min(1, "scheme must not be empty")
      .refine((val) => HTTP_TOKEN_REGEX.test(val), {
        message: "scheme must be a valid HTTP auth scheme token",
      })
      .optional(),
  })
  .strict();

export const authConfigSchema = z
  .object({
    register: z
      .object({
        method: httpMethodSchema,
        path: relativePathSchema,
        payloadTemplate: payloadTemplateSchema,
      })
      .strict(),
    login: z
      .object({
        method: httpMethodSchema,
        path: relativePathSchema,
        payloadTemplate: payloadTemplateSchema,
        tokenExtraction: tokenExtractionSchema,
      })
      .strict(),
  })
  .strict();

export const identitySchema = z
  .object({
    email: z.string().email("Identity email must be a valid email address"),
    password: z.string().min(1, "Identity password placeholder must not be empty"),
    name: z.string().trim().min(1).optional(),
    role: z.string().trim().min(1).optional(),
  })
  .strict();

export const identitiesConfigSchema = z
  .object({
    alice: identitySchema,
    bob: identitySchema,
  })
  .strict();

export const seedRecordSchema = z
  .record(z.string(), z.unknown())
  .refine((obj) => Object.keys(obj).length > 0, {
    message: "Seed record must not be empty",
  });

export const resourceSeedSchema = z
  .object({
    name: z.string().trim().min(1, "Resource name must not be empty"),
    endpoint: z
      .object({
        create: z
          .object({
            method: httpMethodSchema,
            path: relativePathSchema,
          })
          .strict(),
        idField: z.string().trim().min(1, "idField must not be empty"),
      })
      .strict(),
    ownerField: z.string().trim().min(1, "ownerField must not be empty"),
    seed: z
      .object({
        alice: z
          .array(seedRecordSchema)
          .min(1, "At least one Alice seed record is required"),
        bob: z
          .array(seedRecordSchema)
          .min(1, "At least one Bob seed record is required"),
      })
      .strict(),
  })
  .strict();

export const permyxConfigSchema = z
  .object({
    schemaVersion: z.literal(1),
    target: targetMetadataSchema,
    setup: setupConfigSchema,
    healthCheck: healthCheckConfigSchema,
    auth: authConfigSchema,
    identities: identitiesConfigSchema,
    resources: z
      .array(resourceSeedSchema)
      .min(1, "At least one resource seed definition is required"),
  })
  .strict();

export type HttpMethod = z.infer<typeof httpMethodSchema>;
export type PermyxConfig = z.infer<typeof permyxConfigSchema>;
export type IdentityConfig = z.infer<typeof identitySchema>;
export type ResourceSeedConfig = z.infer<typeof resourceSeedSchema>;

