import { createHash } from "node:crypto";
import type { HttpEvidenceRecord } from "../executor/types.js";

export const REDACTED_VALUE = "[REDACTED]";

const SENSITIVE_HEADER_NAMES = new Set([
  "authorization",
  "cookie",
  "set-cookie",
  "proxy-authorization",
  "x-api-key",
  "x-auth-token",
]);

const SENSITIVE_BODY_KEY_PATTERN =
  /^(password|secret|token|access_?token|refresh_?token|api_?key|credential|authorization|cookie)$/i;

function normalizeKnownSecrets(knownSecrets: readonly string[]): string[] {
  const unique = new Set<string>();
  for (const secret of knownSecrets) {
    if (secret.length > 0) {
      unique.add(secret);
    }
  }
  return [...unique].sort((a, b) => b.length - a.length);
}

/**
 * Replaces known secret substrings using exact, case-sensitive matching,
 * ordered longest-first so shorter prefixes cannot cause partial leakage.
 */
function maskKnownSecrets(
  input: string,
  knownSecrets: readonly string[],
): string {
  let output = input;
  for (const secret of normalizeKnownSecrets(knownSecrets)) {
    if (output.includes(secret)) {
      output = output.split(secret).join(REDACTED_VALUE);
    }
  }
  return output;
}

/**
 * Redacts sensitive HTTP headers and any known session token values.
 */
export function redactHeaders(
  headers: Readonly<Record<string, string | readonly string[] | undefined>>,
  knownSecrets: readonly string[] = [],
): Record<string, string | readonly string[]> {
  const result: Record<string, string | readonly string[]> = {};

  for (const [key, value] of Object.entries(headers)) {
    if (value === undefined) continue;
    const lower = key.toLowerCase();

    if (SENSITIVE_HEADER_NAMES.has(lower)) {
      result[key] = Array.isArray(value)
        ? value.map(() => REDACTED_VALUE)
        : REDACTED_VALUE;
      continue;
    }

    if (Array.isArray(value)) {
      result[key] = value.map((item) => maskKnownSecrets(item, knownSecrets));
    } else if (typeof value === "string") {
      result[key] = maskKnownSecrets(value, knownSecrets);
    }
  }

  return result;
}

/**
 * Recursively redacts sensitive fields and known secret substrings in request/response bodies.
 */
export function redactBody(
  body: unknown,
  knownSecrets: readonly string[] = [],
): unknown {
  if (body === null || body === undefined) {
    return body;
  }

  if (typeof body === "string") {
    return maskKnownSecrets(body, knownSecrets);
  }

  if (Array.isArray(body)) {
    return body.map((item) => redactBody(item, knownSecrets));
  }

  if (typeof body === "object") {
    const out: Record<string, unknown> = {};
    for (const [key, val] of Object.entries(body as Record<string, unknown>)) {
      if (SENSITIVE_BODY_KEY_PATTERN.test(key)) {
        out[key] = REDACTED_VALUE;
      } else {
        out[key] = redactBody(val, knownSecrets);
      }
    }
    return out;
  }

  return body;
}

/**
 * Deterministic JSON canonicalization (sorted object keys) for consistent hashing.
 */
export function canonicalizeJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }

  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeJson(item)).join(",")}]`;
  }

  const record = value as Record<string, unknown>;
  const keys = Object.keys(record).sort();
  const entries: string[] = [];
  for (const key of keys) {
    const v = record[key];
    if (v === undefined) continue;
    entries.push(`${JSON.stringify(key)}:${canonicalizeJson(v)}`);
  }
  return `{${entries.join(",")}}`;
}

/**
 * Computes a SHA-256 consistency digest over the canonicalized redacted evidence.
 * Note: This is a consistency digest, not a digital signature or proof of origin.
 */
export function computeEvidenceSha256(
  evidence: Omit<HttpEvidenceRecord, "sha256">,
): string {
  return createHash("sha256")
    .update(canonicalizeJson(evidence))
    .digest("hex");
}

