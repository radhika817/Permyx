# Permyx Configuration (`permyx.yaml`)

`permyx.yaml` tells Permyx how to install, start, health-check, authenticate against, and seed an isolated target Express/Mongoose application for BOLA/IDOR testing.

> **Important:** `permyx.yaml` is treated as untrusted input. Schema validation verifies structure and types, **not** shell command safety. Commands are never executed during parsing or validation.

---

## Quick Start

1. Copy or adapt [`examples/permyx.yaml`](../examples/permyx.yaml) to `permyx.yaml` in your project root.
2. Validate it with the CLI:

```bash
permyx config validate
```

Or specify a custom path:

```bash
permyx config validate --file ./examples/permyx.yaml
```

---

## Configuration Sections

### 1. `schemaVersion`
Must be `1`. Identifies the configuration format version.

### 2. `target`
Metadata about the target application:
- `name` *(string, 1–100 chars)*: Application name.
- `version` *(string, 1–50 chars)*: Application version.
- `port` *(integer, 1–65535)*: Port the target HTTP server listens on inside the sandbox.

### 3. `setup`
Commands used later by the isolated sandbox builder/runner (never executed by `permyx config validate`):
- `installCommand` *(non-empty string)*: Dependency installation command.
- `startCommand` *(non-empty string)*: Application startup command.

### 4. `healthCheck`
How Permyx waits for the target server to become ready:
- `method`: One of `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`, `OPTIONS`.
- `path`: Relative API path starting with `/` (e.g. `/api/health`). Full URLs and `..` segments are rejected.
- `timeoutMs` *(integer, 1–300000)*: Maximum wait time in milliseconds (up to 5 minutes).
- `expectedStatus` *(optional integer, 100–599)*: Expected HTTP status code.

### 5. `auth`
Describes how Permyx creates test users and obtains authentication tokens:
- `register`:
  - `method`: HTTP method (e.g. `POST`).
  - `path`: Relative API path (e.g. `/api/auth/register`).
  - `payloadTemplate`: Non-empty key/value template using placeholders like `{{email}}`, `{{password}}`.
- `login`:
  - `method`: HTTP method (e.g. `POST`).
  - `path`: Relative API path (e.g. `/api/auth/login`).
  - `payloadTemplate`: Non-empty key/value template.
  - `tokenExtraction`:
    - `source`: `body`, `header`, or `cookie`.
    - `path`: Dot-path or header/cookie key where the token is returned (e.g. `token` or `data.accessToken`).
    - `headerName` *(optional)*: Header to send on subsequent requests (e.g. `Authorization`).
    - `scheme` *(optional)*: Auth scheme prefix (e.g. `Bearer`).

### 6. `identities`
Defines the two required baseline test identities (`alice` and `bob`) for cross-user authorization checks:
- `email`: Valid email address.
- `password`: Non-empty fixture placeholder (never use real or production credentials).
- `name` *(optional)*, `role` *(optional)*.

### 7. `resources`
A non-empty list of resource types to seed before running tests:
- `name`: Resource name (e.g. `project`).
- `endpoint.create`: `method` and relative `path` to create a resource.
- `endpoint.idField`: Identifier field in the created response/document (e.g. `_id`).
- `ownerField`: Field linking the resource to its owner (e.g. `ownerId`).
- `seed.alice` / `seed.bob`: Non-empty arrays of seed objects for Alice and Bob.

---

## Common Validation Errors

| Error | Cause | Fix |
| --- | --- | --- |
| `Unrecognized key(s) in object` | Unexpected field in a strict section | Remove unknown keys or check spelling |
| `Port must be between 1 and 65535` | Port is `0`, negative, float, or `> 65535` | Use an integer between `1` and `65535` |
| `Path must be a relative API path starting with '/'` | Full URL (`http://...`) or missing leading `/` | Use a relative path like `/api/health` |
| `timeoutMs must not exceed 300000ms` | Timeout is `<= 0` or `> 300000` | Use a positive integer `<= 300000` |
| `Disallowed YAML tag(s) detected` | Custom/unsafe YAML tags like `!!js/function` | Remove all custom YAML tags |

---

## Security Considerations

- **No code execution:** `parsePermyxConfig` uses the `yaml` parser in strict YAML 1.2 `core` schema mode with `customTags: []` and never calls `eval` or `Function`.
- **No silent defaults:** Invalid values are rejected rather than replaced with fallback defaults.
- **No secret leakage:** Validation errors report field paths and rules without echoing sensitive values (such as passwords or tokens).
- **Fixture placeholders only:** Never commit real API keys, tokens, or production passwords in `permyx.yaml`.

