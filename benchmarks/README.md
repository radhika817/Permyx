# Permyx BOLA Benchmark (10 Vulnerable / Secure Fixture Pairs)

This directory contains 10 deterministic vulnerable/secure fixture pairs for evaluating Permyx's `SessionManager`, `ResourceSeeder`, `ControlledHttpExecutor`, `StateInspector`, and `DeterministicVerifier`.

## Running the Benchmark

```bash
pnpm exec vitest run benchmarks/evaluation/benchmark.test.ts
```

## Fixture Pair Inventory

| # | ID | Action | Vulnerability Scenario | Expected Vulnerable Verdict | Expected Secure Verdict |
| --- | --- | --- | --- | --- | --- |
| 1 | `01-project-read-missing-owner` | `read` | `GET /api/projects/:id` queries by ID only without `ownerId` check | `CONFIRMED` | `NOT_REPRODUCED` |
| 2 | `02-project-update-missing-owner` | `update` | `PATCH /api/projects/:id` updates `title` without `ownerId` check | `CONFIRMED` | `NOT_REPRODUCED` |
| 3 | `03-project-delete-missing-owner` | `delete` | `DELETE /api/projects/:id` deletes record without `ownerId` check | `CONFIRMED` | `NOT_REPRODUCED` |
| 4 | `04-note-read-query-owner-spoof` | `read` | `GET /api/notes/:id` trusts `?ownerId=` query param instead of authenticated user | `CONFIRMED` | `NOT_REPRODUCED` |
| 5 | `05-note-update-mass-assignment` | `update` | `PUT /api/notes/:id` overwrites protected `content` without owner filter | `CONFIRMED` | `NOT_REPRODUCED` |
| 6 | `06-invoice-read-subresource` | `read` | `GET /api/invoices/:id` returns invoice by ID without checking `accountOwner` | `CONFIRMED` | `NOT_REPRODUCED` |
| 7 | `07-invoice-delete-missing-owner` | `delete` | `DELETE /api/invoices/:id` removes invoice without `accountOwner` check | `CONFIRMED` | `NOT_REPRODUCED` |
| 8 | `08-task-update-partial-patch` | `update` | `PATCH /api/tasks/:id` mutates `status` & `summary` without `assigneeId` check | `CONFIRMED` | `NOT_REPRODUCED` |
| 9 | `09-document-read-auth-vs-owner` | `read` | `GET /api/documents/:id` enforces JWT auth (`401` anon) but omits owner check | `CONFIRMED` | `NOT_REPRODUCED` |
| 10 | `10-comment-delete-author-mismatch` | `delete` | `DELETE /api/comments/:id` checks session exists but omits `authorId === user.id` | `CONFIRMED` | `NOT_REPRODUCED` |

