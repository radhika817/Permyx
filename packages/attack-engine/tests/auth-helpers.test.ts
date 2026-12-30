import { describe, expect, it } from "vitest";
import {
  AttackEngineError,
  extractAuthToken,
  substituteIdentityTemplate,
} from "../src/index.js";

describe("auth template substitution", () => {
  it("substitutes all supported placeholders recursively without mutating original template", () => {
    const template = {
      credentials: {
        email: "{{email}}",
        password: "{{password}}",
      },
      profile: ["{{name}}", "{{role}}"],
      summary: "User {{name}} ({{role}})",
      count: 1,
    };
    const snapshot = structuredClone(template);

    const resolved = substituteIdentityTemplate(template, {
      email: "alice@example.test",
      password: "alice-password",
      name: "Alice",
      role: "admin",
    });

    expect(template).toEqual(snapshot);
    expect(resolved).toEqual({
      credentials: {
        email: "alice@example.test",
        password: "alice-password",
      },
      profile: ["Alice", "admin"],
      summary: "User Alice (admin)",
      count: 1,
    });
  });

  it("rejects unknown placeholders, expression syntax, and missing optional fields", () => {
    expect(() =>
      substituteIdentityTemplate(
        { bad: "{{process.exit(1)}}" },
        { email: "a@b.test", password: "p" },
      ),
    ).toThrowError(AttackEngineError);

    expect(() =>
      substituteIdentityTemplate(
        { bad: "{{constructor}}" },
        { email: "a@b.test", password: "p" },
      ),
    ).toThrowError(AttackEngineError);

    expect(() =>
      substituteIdentityTemplate(
        { name: "{{name}}" },
        { email: "a@b.test", password: "p" },
      ),
    ).toThrowError(/identity 'name' is not configured/);

    expect(() =>
      substituteIdentityTemplate(
        { role: "{{role}}" },
        { email: "a@b.test", password: "p" },
      ),
    ).toThrowError(/identity 'role' is not configured/);
  });
});

describe("auth token extraction", () => {
  it("extracts tokens from nested JSON body, response headers, and Set-Cookie", () => {
    expect(
      extractAuthToken(
        {
          status: 200,
          headers: {},
          body: { data: { accessToken: "jwt-body-123" } },
          bodyTruncated: false,
        },
        { source: "body", path: "data.accessToken" },
      ),
    ).toBe("jwt-body-123");

    expect(
      extractAuthToken(
        {
          status: 200,
          headers: { "X-Auth-Token": "Bearer jwt-hdr-456" },
          body: null,
          bodyTruncated: false,
        },
        { source: "header", path: "x-auth-token", scheme: "Bearer" },
      ),
    ).toBe("jwt-hdr-456");

    expect(
      extractAuthToken(
        {
          status: 200,
          headers: {
            "set-cookie": [
              "theme=dark; Path=/",
              "sid=cookie-tok-789; HttpOnly; SameSite=Lax",
            ],
          },
          body: null,
          bodyTruncated: false,
        },
        { source: "cookie", path: "sid" },
      ),
    ).toBe("cookie-tok-789");
  });

  it("rejects dangerous paths, missing tokens, and truncated bodies without leaking raw response content", () => {
    for (const badPath of ["__proto__.polluted", "data.constructor", "prototype"]) {
      expect(() =>
        extractAuthToken(
          {
            status: 200,
            headers: {},
            body: { data: { token: "t" } },
            bodyTruncated: false,
          },
          { source: "body", path: badPath },
        ),
      ).toThrowError(AttackEngineError);
    }

    const secretMarker = "RAW_RESPONSE_SECRET_DO_NOT_LEAK";
    try {
      extractAuthToken(
        {
          status: 200,
          headers: {},
          body: { other: secretMarker },
          bodyTruncated: false,
        },
        { source: "body", path: "token" },
      );
      expect.fail("Expected extraction to throw");
    } catch (err) {
      expect(err).toBeInstanceOf(AttackEngineError);
      expect((err as Error).message).not.toContain(secretMarker);
    }

    expect(() =>
      extractAuthToken(
        {
          status: 200,
          headers: {},
          body: "not-json",
          bodyTruncated: true,
        },
        { source: "body", path: "token" },
      ),
    ).toThrowError(/truncated/);
  });

  it("rejects non-string JSON tokens and tokens containing ASCII control characters", () => {
    for (const nonString of [12345, { nested: "tok" }, ["tok"], true, null]) {
      expect(() =>
        extractAuthToken(
          {
            status: 200,
            headers: {},
            body: { token: nonString },
            bodyTruncated: false,
          },
          { source: "body", path: "token" },
        ),
      ).toThrowError(AttackEngineError);
    }

    const controlTokens = ["tok\r\nX-Injected: 1", "tok\u0000null", "tok\u007fdel"];
    for (const badToken of controlTokens) {
      expect(() =>
        extractAuthToken(
          {
            status: 200,
            headers: {},
            body: { token: badToken },
            bodyTruncated: false,
          },
          { source: "body", path: "token" },
        ),
      ).toThrowError(/control characters/);

      expect(() =>
        extractAuthToken(
          {
            status: 200,
            headers: { "x-token": badToken },
            body: null,
            bodyTruncated: false,
          },
          { source: "header", path: "x-token" },
        ),
      ).toThrowError(/control characters/);

      expect(() =>
        extractAuthToken(
          {
            status: 200,
            headers: { "set-cookie": `sid=${badToken}; HttpOnly` },
            body: null,
            bodyTruncated: false,
          },
          { source: "cookie", path: "sid" },
        ),
      ).toThrowError(/control characters/);
    }
  });
});

