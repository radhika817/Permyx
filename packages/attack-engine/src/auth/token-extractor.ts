import type { PermyxConfig } from "@permyx/shared";
import { AttackEngineError } from "../executor/types.js";

export type TokenExtractionConfig =
  PermyxConfig["auth"]["login"]["tokenExtraction"];

export interface RawAuthResponse {
  readonly status: number;
  readonly headers: Readonly<Record<string, string | string[] | undefined>>;
  readonly body: unknown;
  readonly bodyTruncated: boolean;
}

const DANGEROUS_SEGMENTS = new Set(["__proto__", "constructor", "prototype"]);

function extractFromBody(body: unknown, dotPath: string): string {
  if (body === null || typeof body !== "object") {
    throw new AttackEngineError(
      "AUTH_TOKEN_EXTRACTION_FAILED",
      `Unable to extract token from body path '${dotPath}': response body is not a JSON object`,
    );
  }

  const segments = dotPath.split(".");
  let current: unknown = body;

  for (const segment of segments) {
    if (segment.length === 0 || DANGEROUS_SEGMENTS.has(segment)) {
      throw new AttackEngineError(
        "AUTH_TOKEN_EXTRACTION_FAILED",
        `Disallowed token extraction path segment '${segment}'`,
      );
    }
    if (
      current === null ||
      typeof current !== "object" ||
      Array.isArray(current) ||
      !Object.hasOwn(current, segment)
    ) {
      throw new AttackEngineError(
        "AUTH_TOKEN_EXTRACTION_FAILED",
        `Token not found at body path '${dotPath}'`,
      );
    }
    current = (current as Record<string, unknown>)[segment];
  }

  if (typeof current !== "string" || current.trim().length === 0) {
    throw new AttackEngineError(
      "AUTH_TOKEN_EXTRACTION_FAILED",
      `Token at body path '${dotPath}' must be a non-empty string`,
    );
  }

  return current;
}

function extractFromHeader(
  headers: Readonly<Record<string, string | string[] | undefined>>,
  headerName: string,
  scheme?: string,
): string {
  const lowerTarget = headerName.toLowerCase();
  let rawValue: string | undefined;

  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === lowerTarget) {
      rawValue = Array.isArray(value) ? value[0] : value;
      break;
    }
  }

  if (typeof rawValue !== "string" || rawValue.trim().length === 0) {
    throw new AttackEngineError(
      "AUTH_TOKEN_EXTRACTION_FAILED",
      `Token header '${headerName}' is missing or empty`,
    );
  }

  let token = rawValue.trim();
  if (scheme) {
    const prefix = `${scheme} `;
    if (token.toLowerCase().startsWith(prefix.toLowerCase())) {
      token = token.slice(prefix.length).trim();
    }
  }

  if (token.length === 0) {
    throw new AttackEngineError(
      "AUTH_TOKEN_EXTRACTION_FAILED",
      `Token header '${headerName}' contained an empty token`,
    );
  }

  return token;
}

function extractFromCookie(
  headers: Readonly<Record<string, string | string[] | undefined>>,
  cookieName: string,
): string {
  let setCookieHeader: string | string[] | undefined;
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === "set-cookie") {
      setCookieHeader = value;
      break;
    }
  }

  const entries = Array.isArray(setCookieHeader)
    ? setCookieHeader
    : typeof setCookieHeader === "string"
      ? [setCookieHeader]
      : [];

  for (const entry of entries) {
    const firstSegment = entry.split(";")[0]?.trim() ?? "";
    const eqIndex = firstSegment.indexOf("=");
    if (eqIndex <= 0) continue;
    const name = firstSegment.slice(0, eqIndex).trim();
    const val = firstSegment.slice(eqIndex + 1).trim();
    if (name === cookieName) {
      if (val.length === 0) {
        throw new AttackEngineError(
          "AUTH_TOKEN_EXTRACTION_FAILED",
          `Cookie '${cookieName}' is empty`,
        );
      }
      return val;
    }
  }

  throw new AttackEngineError(
    "AUTH_TOKEN_EXTRACTION_FAILED",
    `Cookie '${cookieName}' not found in Set-Cookie headers`,
  );
}

function validateExtractedToken(
  token: string,
  source: TokenExtractionConfig["source"],
): string {
  if (token.trim().length === 0 || /[\x00-\x1f\x7f]/.test(token)) {
    throw new AttackEngineError(
      "AUTH_TOKEN_EXTRACTION_FAILED",
      `Extracted token from '${source}' contains invalid or control characters`,
    );
  }
  return token;
}

/**
 * Extracts a non-empty string session token from a raw authentication response.
 * Rejects ASCII control characters and never includes raw response content in errors.
 */
export function extractAuthToken(
  response: RawAuthResponse,
  extraction: TokenExtractionConfig,
): string {
  if (response.bodyTruncated && extraction.source === "body") {
    throw new AttackEngineError(
      "AUTH_TOKEN_EXTRACTION_FAILED",
      "Unable to extract token from truncated authentication response body",
    );
  }

  let token: string;
  switch (extraction.source) {
    case "body":
      token = extractFromBody(response.body, extraction.path);
      break;
    case "header":
      token = extractFromHeader(
        response.headers,
        extraction.path,
        extraction.scheme,
      );
      break;
    case "cookie":
      token = extractFromCookie(response.headers, extraction.path);
      break;
  }

  return validateExtractedToken(token, extraction.source);
}

