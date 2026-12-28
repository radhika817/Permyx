import { describe, expect, it } from "vitest";
import {
  REDACTED_VALUE,
  canonicalizeJson,
  computeEvidenceSha256,
  redactBody,
  redactHeaders,
} from "../src/index.js";

describe("evidence redactor & canonical hashing", () => {
  it("redacts sensitive headers and known secrets", () => {
    const secret = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.alice.sig";
    const headers = redactHeaders(
      {
        Authorization: `Bearer ${secret}`,
        Cookie: "session=abc",
        "Set-Cookie": ["session=abc; HttpOnly"],
        "X-Custom-Header": `prefix-${secret}-suffix`,
        "Content-Type": "application/json",
      },
      [secret],
    );

    expect(headers.Authorization).toBe(REDACTED_VALUE);
    expect(headers.Cookie).toBe(REDACTED_VALUE);
    expect(headers["Set-Cookie"]).toEqual([REDACTED_VALUE]);
    expect(headers["X-Custom-Header"]).toBe(
      `prefix-${REDACTED_VALUE}-suffix`,
    );
    expect(headers["Content-Type"]).toBe("application/json");
  });

  it("recursively redacts sensitive keys and known secrets in JSON bodies", () => {
    const secret = "bob-session-token-xyz";
    const redacted = redactBody(
      {
        user: {
          id: "u1",
          password: "plain-password",
          nested: [{ apiKey: "key-123" }, { note: `leaked ${secret}` }],
        },
        accessToken: secret,
      },
      [secret],
    );

    expect(redacted).toEqual({
      user: {
        id: "u1",
        password: REDACTED_VALUE,
        nested: [
          { apiKey: REDACTED_VALUE },
          { note: `leaked ${REDACTED_VALUE}` },
        ],
      },
      accessToken: REDACTED_VALUE,
    });
  });

  it("produces deterministic canonical JSON and SHA-256 digests", () => {
    const a = canonicalizeJson({ b: 2, a: { y: 1, x: 0 } });
    const b = canonicalizeJson({ a: { x: 0, y: 1 }, b: 2 });
    expect(a).toBe(b);
    expect(a).toBe('{"a":{"x":0,"y":1},"b":2}');

    const base = {
      requestId: "req-1",
      sandboxId: "sbx-1",
      timestamp: "2026-12-28T00:00:00.000Z",
      actor: "bob" as const,
      request: {
        method: "GET" as const,
        path: "/api/projects/1",
        headers: { accept: "application/json" },
        body: null,
      },
      response: {
        status: 200,
        headers: { "content-type": "application/json" },
        body: { id: "1" },
        bodyTruncated: false,
        durationMs: 12,
      },
    };

    const h1 = computeEvidenceSha256(base);
    const h2 = computeEvidenceSha256(base);
    expect(h1).toBe(h2);
    expect(h1).toMatch(/^[a-f0-9]{64}$/);
  });

  it("redacts overlapping, duplicate, empty, and repeated knownSecrets case-sensitively", () => {
    const secrets = ["", "abc", "abcdef", "abc", "SecretToken"];

    expect(redactBody("abcdef", secrets)).toBe(REDACTED_VALUE);
    expect(redactBody("prefix abcdef middle abc suffix", secrets)).toBe(
      `prefix ${REDACTED_VALUE} middle ${REDACTED_VALUE} suffix`,
    );
    // Case-sensitive matching: exact case is redacted, different case is preserved
    expect(redactBody("SecretToken and secrettoken", secrets)).toBe(
      `${REDACTED_VALUE} and secrettoken`,
    );
  });
});

