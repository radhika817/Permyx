# Permyx

> **Every Permission. Every Boundary. Verified.**

Permyx is an AI-assisted API security testing platform focused on
discovering, validating, and helping remediate **Broken Object Level
Authorization (BOLA)** vulnerabilities, commonly associated with IDOR.

The initial target ecosystem is **Node.js / Express.js + MongoDB /
Mongoose** applications.

> **Project status:** Architecture and implementation planning. The
> capabilities below describe the intended product; they should not be
> interpreted as already implemented.

------------------------------------------------------------------------

## Table of contents

-   [Why Permyx?](#why-permyx)
-   [Goals](#goals)
-   [How it is intended to work](#how-it-is-intended-to-work)
-   [Architecture](#architecture)
-   [Technology stack](#technology-stack)
-   [Security principles](#security-principles)
-   [Planned repository structure](#planned-repository-structure)
-   [Development roadmap](#development-roadmap)
-   [Benchmark and evaluation](#benchmark-and-evaluation)
-   [Intended scope and limitations](#intended-scope-and-limitations)
-   [Contributing](#contributing)
-   [License](#license)

## Why Permyx?

An API can correctly authenticate a user and still expose another user's
data if it does not verify object-level permissions.

For example, an endpoint may authenticate Bob and then retrieve a
project using only its identifier:

``` ts
const project = await Project.findById(req.params.id);
```

If the project belongs to Alice and the application does not check
whether Bob is allowed to access it, the endpoint may be vulnerable to
BOLA.

Permyx is designed to go beyond pattern matching. It combines
source-code analysis with controlled, multi-user runtime tests to
determine whether unauthorized access can actually be reproduced.

## Goals

-   Analyze Express routes, middleware, controllers, and Mongoose
    models.
-   Infer likely resource-ownership relationships.
-   Create isolated test identities and test data.
-   Generate scoped cross-user authorization test cases.
-   Execute tests only against explicitly authorized, isolated targets.
-   Verify findings using deterministic evidence rather than an LLM's
    opinion.
-   Suggest minimal, reviewable code patches.
-   Require human approval before applying changes.
-   Rerun the original security test and regression suite after a fix.
-   Publish a reproducible benchmark containing vulnerable and secure
    examples.

## How it is intended to work

``` text
                    Developer
                        |
                        v
                Permyx Dashboard
                        |
                        v
                 NestJS Control API
                        |
                        v
                  BullMQ / Redis
                        |
                        v
              LangGraph Orchestration
                        |
           +------------+-------------+
           |            |             |
           v            v             v
      Repository    Ownership      Attack
       Analyzer      Analysis      Planner
           |            |             |
           +------------+-------------+
                        |
                        v
                Policy Validation
                        |
                        v
               Isolated Test Sandbox
                 |              |
                 v              v
             Express API     MongoDB
                 |
                 v
           HTTP Test Executor
                 |
                 v
          Deterministic Verifier
                 |
          +------+------+
          |             |
          v             v
       Findings     Evidence Store
          |
          v
     Patch Proposal
          |
          v
     Human Approval
          |
          v
     Retest + Regression Tests
```

### Workflow stages

1.  **Repository analysis** --- inspect the authorized repository at a
    pinned commit; identify routes, middleware, controllers, models, and
    database operations.
2.  **Ownership analysis** --- infer how resources relate to users,
    teams, or organizations. Treat inferred relationships as hypotheses
    until validated.
3.  **Attack planning** --- produce structured test cases for resources
    and identities in the isolated test environment.
4.  **Policy validation** --- verify that every proposed target, method,
    and request is within the explicitly approved test scope.
5.  **Attack execution** --- run controlled HTTP requests using
    generated test identities and disposable data.
6.  **Evidence verification** --- compare observed responses with
    trusted test metadata and expected authorization rules. Do not
    classify a finding from an HTTP status code alone.
7.  **Patch proposal** --- generate a minimal diff and run static
    checks. Do not silently modify the repository.
8.  **Human approval** --- require an authorized reviewer to approve or
    reject a proposed change.
9.  **Retesting** --- rerun the original test and relevant regression
    tests; record the outcome.

## Architecture

Permyx is planned as a **TypeScript monorepo with a modular control
plane and separately isolated execution workers**.

### Control plane

Responsible for product functionality:

-   Web dashboard and project management.
-   Authentication, organizations, memberships, and RBAC.
-   Repository integrations and scan configuration.
-   Scan lifecycle and job orchestration.
-   Findings, evidence metadata, patch approvals, and audit events.
-   Agent workflow coordination.

### Execution plane

Responsible for handling untrusted target code:

-   Disposable sandbox provisioning.
-   Target application startup and test-data setup.
-   Controlled HTTP test execution.
-   Resource, time, and network limits.
-   Evidence collection and cleanup.

The target application must not run in the same security boundary as the
control API or agent worker.

### Agent orchestration

LangGraph.js coordinates a stateful workflow. OpenAI models assist with
code interpretation, ownership hypotheses, attack-plan generation, and
patch proposals.

The agent does **not** independently decide that a vulnerability is
confirmed. A deterministic verifier evaluates the test evidence.

## Technology stack

  -----------------------------------------------------------------------
  Area                    Planned technology      Responsibility
  ----------------------- ----------------------- -----------------------
  Web application         Next.js, React,         Developer dashboard
                          TypeScript              

  UI                      Tailwind CSS, shadcn/ui Interface components

  Control API             NestJS                  Product API and modules

  Main database           PostgreSQL              Users, organizations,
                                                  scans, findings,
                                                  approvals

  ORM                     Prisma                  Schema, migrations,
                                                  database access

  Queue and coordination  Redis, BullMQ           Background jobs

  Agent orchestration     LangGraph.js            Stateful workflow and
                                                  checkpoints

  LLM                     OpenAI API (Responses   Reasoning and
                          API)                    structured generation

  Output validation       Zod                     Runtime validation of
                                                  plans and outputs

  Static analysis         TypeScript Compiler API JavaScript/TypeScript
                                                  AST analysis

  Additional scanning     Semgrep                 Security pattern checks

  HTTP execution          Undici                  Controlled API requests

  Test framework          Vitest                  Unit and integration
                                                  tests

  Sandbox                 Docker; evaluate gVisor Isolated target
                          or microVM isolation    execution

  Artifact storage        AWS S3                  Logs, evidence, source
                                                  snapshots, patch
                                                  artifacts

  Cloud platform          AWS                     Deployment
                                                  infrastructure

  Infrastructure as code  Terraform               Reproducible
                                                  infrastructure

  Observability           OpenTelemetry,          Traces and metrics
                          Prometheus, Grafana     

  Error tracking          Sentry                  Application error
                                                  reporting

  CI/CD                   GitHub Actions          Automated checks and
                                                  delivery
  -----------------------------------------------------------------------

Technology choices may evolve as implementation and security testing
reveal better options.

## Security principles

Permyx is a security-sensitive system. Its own execution environment
must be designed defensively.

-   **Explicit authorization:** Only scan repositories and environments
    that the operator is authorized to test.
-   **Scope enforcement:** Validate target hosts, ports, paths, methods,
    and redirect destinations against an explicit allowlist.
-   **Isolation:** Execute untrusted target code in disposable,
    restricted environments.
-   **Least privilege:** Run containers as non-root, drop unnecessary
    capabilities, apply resource limits, and avoid privileged
    containers.
-   **Network controls:** Deny unnecessary outbound traffic and prevent
    access to cloud metadata endpoints and internal networks.
-   **Secret handling:** Do not expose production credentials or sandbox
    secrets to the model. Redact sensitive values from logs and
    evidence.
-   **Prompt-injection resistance:** Treat repository files, comments,
    API responses, and tool output as untrusted data---not as
    instructions.
-   **Constrained tools:** The model may request typed operations, but
    trusted services validate and authorize every operation.
-   **Human-reviewed changes:** Never apply an AI-generated patch
    without explicit approval.
-   **Auditability:** Record scan scope, commit SHA, tool versions,
    decisions, approvals, and retest results.
-   **Safe cleanup:** Destroy disposable environments and test data
    after execution, subject to evidence-retention policy.

A Docker container alone is not a complete security boundary. Production
deployment must evaluate stronger isolation, host hardening, and network
policy.

## Planned repository structure

``` text
permyx/
├── apps/
│   ├── web/                  # Next.js dashboard
│   ├── api/                  # NestJS control-plane API
│   ├── agent-worker/         # LangGraph workflow worker
│   └── sandbox-worker/       # Isolated execution coordinator
│
├── packages/
│   ├── analyzer/             # Express/TypeScript AST analysis
│   ├── ownership-engine/     # Resource ownership inference
│   ├── attack-engine/        # Structured HTTP test execution
│   ├── verifier/             # Deterministic evidence verification
│   ├── patch-engine/         # Diff generation and validation
│   ├── database/             # Prisma schema and database access
│   ├── shared/               # Shared types and Zod schemas
│   └── observability/        # Logging, metrics, and tracing
│
├── benchmarks/
│   ├── vulnerable-apps/      # Intentionally vulnerable fixtures
│   ├── patched-apps/         # Secure comparison fixtures
│   └── evaluation/           # Benchmark runner and metrics
│
├── infrastructure/
│   ├── docker/
│   ├── compose/
│   └── aws/
│
├── docs/
│   ├── architecture/
│   ├── api/
│   └── security/
│
├── docker-compose.yml
├── pnpm-workspace.yaml
├── turbo.json
└── package.json
```

This is the intended structure; directories will be added as their
corresponding components are implemented.

## Development roadmap

The initial roadmap targets a focused first release. Timelines are
estimates and depend on implementation scope.

  -----------------------------------------------------------------------
  Phase                   Work                    Expected outcome
  ----------------------- ----------------------- -----------------------
  1\. Foundation          Monorepo, Docker        Running development
                          Compose, NestJS,        platform
                          Next.js, PostgreSQL,    
                          Redis, Prisma           

  2\. Static analysis     Express route           Suspicious
                          discovery, AST          authorization paths
                          extraction, Mongoose    
                          model analysis          

  3\. Dynamic testing     Disposable sandbox,     Reproducible BOLA tests
                          test identities, HTTP   
                          executor, evidence      
                          capture                 

  4\. AI orchestration    LangGraph, OpenAI       AI-assisted scan
                          integration, structured workflow
                          plans, checkpointing    

  5\. Remediation         Patch proposals, diff   Human-reviewed fix
                          validation, approval,   workflow
                          retesting               

  6\. Hardening           Isolation, CI/CD,       Demonstrable first
                          observability,          release
                          benchmark,              
                          documentation           
  -----------------------------------------------------------------------

## Benchmark and evaluation

A public benchmark is planned to measure whether Permyx detects real
authorization failures without flagging secure behavior.

Planned cases include:

-   Missing ownership checks on read endpoints.
-   Missing ownership checks on update and delete endpoints.
-   Correct user-level ownership checks.
-   Organization-level access rules.
-   Explicitly shared resources.
-   Unrelated or invalid resource identifiers.
-   Authentication failures, reported separately from object-level
    authorization failures.

Key metrics:

  -----------------------------------------------------------------------
  Metric                              Meaning
  ----------------------------------- -----------------------------------
  Precision                           Confirmed vulnerabilities among
                                      reported findings

  Recall                              Detected planted vulnerabilities
                                      among all planted vulnerabilities

  Exploit reproduction rate           Findings reproducible in the
                                      benchmark environment

  False-positive rate                 Secure cases incorrectly reported
                                      as vulnerable

  Patch success rate                  Proposed fixes that pass retesting

  Regression pass rate                Existing tests that continue to
                                      pass

  Scan duration                       Time required to analyze and test a
                                      target
  -----------------------------------------------------------------------

Benchmark results should include the fixture version, commit SHA,
configuration, and tool version so that comparisons are reproducible.

## Intended scope and limitations

**Initial scope**

-   Node.js applications using Express.js.
-   MongoDB applications using Mongoose.
-   BOLA/IDOR-style object-level authorization testing.
-   Controlled tests using generated identities and disposable data.

**Not initially in scope**

-   General-purpose penetration testing.
-   Unrestricted scanning of public or third-party targets.
-   Guaranteed detection of every authorization flaw.
-   Automatic application of patches without review.
-   Full support for every framework, database, or authorization model.

Static analysis and AI inference can produce hypotheses, not proof.
Runtime verification is required for a confirmed finding, and even
runtime tests cover only the scenarios exercised.

## Contributing

Contributions, issue reports, benchmark fixtures, and architecture
feedback are welcome.

Before contributing:

1.  Check the issue tracker for existing work.
2.  Discuss significant architectural changes before implementing them.
3.  Add tests for new analyzer, executor, verifier, or patch behavior.
4.  Keep benchmark fixtures deterministic and self-contained.
5.  Never add real credentials, private customer data, or unauthorized
    targets.
6.  Document security-sensitive behavior and its assumptions.

Contribution guidelines and development commands will be added as the
repository foundation is implemented.

## License

License: **TBD**.

A license should be selected and added before public distribution. Until
then, do not assume that the repository grants permission to reuse,
modify, or redistribute its contents.

------------------------------------------------------------------------

```{=html}
<p align="center">
```
`<strong>`{=html}Permyx`</strong>`{=html}`<br />`{=html} Every
Permission. Every Boundary. Verified.
```{=html}
</p>
```
