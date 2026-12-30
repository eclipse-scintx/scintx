# Eclipse SCINTX

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/eclipse-scintx/scintx/badge)](https://scorecard.dev/viewer/?uri=github.com/eclipse-scintx/scintx)

> **S**upply **C**hain **INT**elligence E**X**change — a reusable gateway connecting software registries and consumers with supply-chain security providers.

---

## Overview

The Eclipse SCINTX gateway provides a containerized HTTP service for artifact submission, validation (`purl`, cryptographic `digest`, or raw `content` bytes), persistent status tracking, and health probing.

[docs/PHILOSOPHY.md](docs/PHILOSOPHY.md) explains why SCINTX exists. [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) describes its parts, and [docs/PRINCIPLES.md](docs/PRINCIPLES.md) describes how we build them.

---

## Quick Start (Local Binary)

Requires [Go 1.26.10+](https://go.dev/dl/).

```bash
make build
./bin/scintx serve
```

The gateway listens on `127.0.0.1:8080` and scans Package URLs with the public OSV API. No credentials are needed for that.

Or run the end-to-end demonstration from submission to policy decision. By default it starts a local server with recorded OSV and OSS Index fixtures (`test/e2e/testdata/`), so it needs no network access and ignores any provider settings in your environment:

```bash
make demo
```

The demo logs which mode it runs. The gateway uses port `18080` and the fixture server the next port up (`18081`).

| Variable | Effect |
|---|---|
| `SCINTX_DEMO_PORT` | Gateway port. |
| `SCINTX_DEMO_FIXTURE_PORT` | Fixture server port. Defaults to the gateway port plus one. |
| `SCINTX_DEMO_LIVE=1` | Use the provider settings in your environment instead of the fixture server. With none set, this is the live OSV API (`https://api.osv.dev`). |
| `SCINTX_DEMO_URL` | Run against an already-running gateway. The restart step is skipped. |

---

## Container Build and Run

Build the reproducible, non-root container image:

```bash
docker build -t scintx-gateway:latest .
```

Run the container with a mounted `/data` volume for persistent SQLite storage:

```bash
docker run --rm -p 8080:8080 -v scintx-data:/data scintx-gateway:latest
```

To check that the image builds, starts, and reports healthy, run `make image-check`. CI runs the same check on every pull request.

## Docker Compose reference environment

Requires Docker Compose or Podman Compose. One command brings up the gateway, PostgreSQL, and a fixture server that replays the recorded OSV and OSS Index responses in `test/e2e/testdata/`:

```bash
docker compose up --build
```

Compose waits until PostgreSQL, the fixture server, and the gateway report healthy, then starts the gateway. The API is at `http://127.0.0.1:8080`. The default policy is `policies/baseline-security.yaml`. Live provider access is off, and the repository contains no provider credentials.

These inputs reach each policy decision outcome:

```bash
# satisfied, with the needs-review annotation
curl -sS -X POST http://127.0.0.1:8080/v1/submissions \
  -H 'Content-Type: application/json' \
  -d '{"artifact": {"purl": "pkg:npm/lodash@4.17.20"}}'

# violated by critical-vulnerability
curl -sS -X POST http://127.0.0.1:8080/v1/submissions \
  -H 'Content-Type: application/json' \
  -d '{"artifact": {"purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}}'

# undetermined: no adapter can scan a digest
curl -sS -X POST http://127.0.0.1:8080/v1/submissions \
  -H 'Content-Type: application/json' \
  -d '{"artifact": {"digest": {"algorithm": "sha256", "value": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}}}'
```

Poll `GET /v1/submissions/<id>` until the status is `completed`, `partial`, or `failed`, then read `/policy-report`. `SCINTX_DEMO_URL=http://127.0.0.1:8080 SCINTX_DEMO_FIXTURES=1 ./scripts/demo.sh` runs the same workflow end to end.

Tear the environment down, including its volumes:

```bash
docker compose down -v
```

To use live providers instead of the fixture server:

```bash
docker compose -f compose.yaml -f compose.live.yaml up --build
```

OSV then uses the public API. OSS Index stays off unless `SCINTX_OSSINDEX_TOKEN` or `SCINTX_OSSINDEX_BASE_URL` is set in the environment. `SCINTX_COMPOSE_PORT` changes the published gateway port (default `8080`). The port is published on `127.0.0.1` only. To let other machines connect, set `SCINTX_AUTH_BEARER_TOKEN` and `SCINTX_COMPOSE_BIND=0.0.0.0`, in the environment or in `.env`.

`make compose-check` starts the default environment, runs the reference workflow, and tears it down. CI runs the same check on every pull request.

### Container Runtime and Filesystem Requirements

- **Minimal runtime:** Built on `gcr.io/distroless/static-debian12:nonroot` with a statically linked Go binary (`/scintx`).
- **Non-root execution:** Runs as UID/GID `65532:65532` (`nonroot`).
- **Filesystem requirements:**
  - `/scintx`: Read-only gateway executable.
  - `/app/gateway.yaml`: Read-only default gateway configuration.
  - `/app/policies`: Read-only built-in YAML policies directory (`baseline-security.yaml`).
  - `/data`: Writable directory (owned by `65532:65532`) for the default SQLite database (`file:/data/scintx.db`) and WAL files when using embedded SQLite storage. It also holds uploaded content under `/data/blobs` (`SCINTX_BLOB_DIR`), so it must be writable even when PostgreSQL is configured. The gateway checks this at startup and stops with a clear error if it cannot write there.
  - `/tmp`: Not used. A `multipart/form-data` upload is hashed and written to `/data/blobs` as it streams in. It is never buffered in memory. The container supports `--read-only` root filesystems when `/data` is mounted.

---

## Liveness and Readiness Probes

The gateway exposes HTTP health endpoints and a built-in CLI probe subcommand (`scintx health`) that works inside the distroless image without `curl` or a shell:

- **Liveness (`GET /healthz`):** Returns `200 OK` (`{"status":"ok"}`) when the HTTP server process is alive.
- **Readiness (`GET /readyz`):** Returns `200 OK` (`{"status":"ready"}`) when configuration is loaded, the persistent database (`SQLite` or `PostgreSQL`) responds to a health ping, and the server is ready to accept submissions. Returns `503 Service Unavailable` during graceful shutdown or if storage is unreachable.
- **Container probe command:** `["/scintx", "health"]` (configured as the `Dockerfile` `HEALTHCHECK`).

---

## Configuration and Credential Handling

Configuration values resolve in precedence order (highest to lowest):

1. **Environment variables and mounted `*_FILE` secret files** (e.g., `SCINTX_ADDR`, `SCINTX_INSTANCE_ID`, `SCINTX_WORKERS`, `SCINTX_MAX_CONTENT_BYTES`, `SCINTX_POLICIES_DIR`, `SCINTX_DEFAULT_POLICY`, `SCINTX_DATABASE_URL`, `SCINTX_DATABASE_URL_FILE`, `SCINTX_BLOB_DIR`, `SCINTX_TLS_CERT_FILE`, `SCINTX_TLS_KEY_FILE`, `SCINTX_AUTH_BEARER_TOKEN`, `SCINTX_AUTH_BEARER_TOKEN_FILE`)
2. **Gateway configuration file** (`gateway.yaml` or `SCINTX_CONFIG`)
3. **Built-in defaults**

Secrets and database credentials are supplied via environment variables or mounted secret files (`*_FILE`) and are never written into `gateway.yaml` or API responses.

### Provider adapters

Provider adapters are configured with environment variables only.

| Variable | Provider | Purpose |
|---|---|---|
| `SCINTX_OSV_BASE_URL` | OSV | Optional. Overrides `https://api.osv.dev`, for example to use a mirror. |
| `SCINTX_OSV_BEARER_TOKEN` (`SCINTX_OSV_BEARER_TOKEN_FILE`) | OSV | Optional. Bearer token for a mirror that requires one. |
| `SCINTX_OSSINDEX_TOKEN` (`SCINTX_OSSINDEX_TOKEN_FILE`) | OSS Index | Sonatype Guide token. Setting it turns the OSS Index adapter on. |
| `SCINTX_OSSINDEX_USERNAME` | OSS Index | Optional. User name sent with the token (defaults to `guide`). |
| `SCINTX_OSSINDEX_BASE_URL` | OSS Index | Optional. Overrides `https://api.guide.sonatype.com`. Setting it without a token turns the adapter on in anonymous mode, for a mirror. |

- **OSV is always on.** It needs no credentials.
- **OSS Index is off by default.** It runs only when a token or a base URL is set.
- **Both adapters scan Package URLs only.** A PURL must carry an exact version; ranges, `1.x` and names such as `latest` are refused. See [docs/CONFORMANCE.md](docs/CONFORMANCE.md#4-adapter-coverage-and-gaps) for the full coverage matrix and gaps across capabilities, ecosystems, identifier forms, and severity mapping.

### Specification conformance

Specification logic (such as the [Package URL specification](https://github.com/package-url/purl-spec) and FIRST.org CVSS v2/v3/v4) is implemented once in shared packages (`api/` and `adapter/`), while adapter-specific conformance logic (`adapter/<provider>/conformance.go`) is explicitly delineated to conform each provider to the specification. When a provider deviates from a specification and cannot be adapted safely, the adapter fails closed and reports why. It never guesses.

[docs/CONFORMANCE.md](docs/CONFORMANCE.md) describes this boundary and lists the provider conformance rules.

---

## Walkthrough: Submit, Poll Status, Policy Decision, and Validation Error

The [OpenAPI 3.1 specification](openapi/scintx.openapi.json) describes the health and readiness probes, submission endpoints, and stored aggregate and policy reports.

### 1. Submit an artifact (`POST /v1/submissions`)

```bash
# High-severity finding: ends as "completed" with policyVerdict "satisfied" and annotation "needs-review".
curl -sS -X POST http://127.0.0.1:8080/v1/submissions \
  -H 'Content-Type: application/json' \
  -d '{"artifact": {"purl": "pkg:npm/lodash@4.17.20"}}'

# Critical vulnerability: ends as "completed" with policyVerdict "violated" and rule "critical-vulnerability".
curl -sS -X POST http://127.0.0.1:8080/v1/submissions \
  -H 'Content-Type: application/json' \
  -d '{"artifact": {"purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}}'
```

### 2. Poll submission status and fetch reports

```bash
curl -sS http://127.0.0.1:8080/v1/submissions/<submission-id>
curl -sS http://127.0.0.1:8080/v1/submissions/<submission-id>/policy-report
curl -sS http://127.0.0.1:8080/v1/submissions/<submission-id>/aggregate-report
```

The `reports` array of a scanned submission holds one normalized report per provider, preserving finding identifiers, severity, and provider provenance (`providerRunId`, `adapterVersion`). When a submission finishes, the gateway builds an `AggregateReport` and evaluates the submission's policy (`policies/baseline-security.yaml` by default, or the `policy` selected at submission time) to produce a `PolicyReport` with `policyVerdict` (`satisfied`, `violated`, or `undetermined`), `evidenceStatus` (`complete`, `partial`, or `unavailable`), and the rules and evidence that produced it. A policy change can affect submissions that are still in progress; see [Policy changes](#persistent-storage-self-healing-restart-behavior-and-limitations).

A submission has three final states:

| Status | Meaning |
| :--- | :--- |
| `completed` | Every provider that ran produced a report. |
| `partial` | At least one provider produced a report, and at least one failed. The reports of the providers that answered are kept. The failed provider's report has the status `errored` and names the reason. |
| `failed` | No provider produced a report. Nothing scanned the artifact. |

A provider counts as failed when it returns a permanent error, or when it still returns a temporary error (such as HTTP 429) after the last retry. Treat `partial` as an incomplete result: a provider that did not answer may know about findings that the others do not.

`evidenceStatus` is `complete` only when every selected provider run and every capability the policy declares completed. A policy can therefore be `satisfied` with `partial` evidence when it declares a capability that no provider covers and no rule needs. To block that case, add a rule such as `licenses.status != "completed"`.

> [!IMPORTANT]
> A capability counts as completed as soon as **one** provider completed it. If another provider for the same capability fails, `<capability>.status` is still `completed` and rules on findings are still decided, without the findings that only the failed provider knows. The verdict can then be `satisfied` with `partial` evidence. A custom policy that must not pass in that case needs the rule that `baseline-security` has: `aggregateReport.providerRuns.any(r => r.status != "completed")`.

The evidence is also `partial` when the policy lists a provider under `providers.requested` that this gateway does not have; the gateway logs a warning about it at startup. An annotation rule that could not be evaluated is listed in `unresolvedRules`, next to unresolved violation rules; it makes the evidence `partial` but does not change the verdict.

The built-in `baseline-security` policy declares `threats` and `vulnerabilities`, and it blocks incomplete runs. If a selected provider fails, or refuses the artifact once it runs (`unsupported_artifact_input`), the verdict is `violated` by `provider-run-incomplete`, even when another provider completed. If no provider was selected, for example because none accepts the input type, the verdict is `undetermined`.

A submission that no provider could scan ends as `failed`. The top-level `error` is a short public reason. If a provider refused the artifact or failed, the exact cause is in the `error` of each check inside `reports`, and in the gateway log. If the policy excludes every provider that supports the artifact, the `reason` is `no_providers_configured` and there are no `reports`; `aggregateReport.providers` says why each provider was left out. For example, an Alpine PURL must name its release:

```bash
# Fails: OSV files Alpine advisories per release, so the release is required.
curl -sS -X POST http://127.0.0.1:8080/v1/submissions \
  -H 'Content-Type: application/json' \
  -d '{"artifact": {"purl": "pkg:apk/alpine/openssl@1.1.1k-r0"}}'

# Works: the distro qualifier names the release.
curl -sS -X POST http://127.0.0.1:8080/v1/submissions \
  -H 'Content-Type: application/json' \
  -d '{"artifact": {"purl": "pkg:apk/alpine/openssl@1.1.1k-r0?distro=v3.14"}}'
```

### 3. Validation failure (`HTTP 422 Unprocessable Entity`)

```bash
curl -i -X POST http://127.0.0.1:8080/v1/submissions \
  -H 'Content-Type: application/json' \
  -d '{"artifact": {"purl": "invalid-purl"}}'
```

A request that the gateway cannot read without guessing gets `400` instead: malformed JSON, an unknown field, or a field that appears twice. Field names that differ only in letter case count as the same field.

---

## Persistent Storage, Self-Healing Restart Behavior, and Limitations

- **Persistent state retention (`SQLite` & `PostgreSQL`):** Submissions are persisted via `database/sql` (`internal/gateway/sql_store.go`). By default, the gateway uses a pure-Go embedded SQLite database (`file:data/scintx.db` locally, `file:/data/scintx.db` in containers) with Write-Ahead Logging (`WAL`). For multi-instance deployments, set `SCINTX_DATABASE_URL` (or `SCINTX_DATABASE_URL_FILE`) to a `postgres://...` connection URI.
- **Self-healing restart behavior (no stuck scans):** Work is claimed from the persistent store using time-bounded leases (`lease_until`) and an execution attempt counter (`attempts`). If the gateway restarts or crashes while a submission is in `accepted` or `running` state, the submission is not killed: once its lease expires, the gateway's normal worker loop automatically re-claims and completes it. If a submission repeatedly fails or crashes across `DefaultMaxAttempts` (3 attempts), it automatically transitions to terminal `failed` state (fail-closed) so scans never get stuck and no separate recovery service is required.
- **Retries and deploys:** An attempt that fails with a retryable error is retried after a backoff (5s, then 10s). If a provider still fails after the last attempt, the submission ends as `partial` when another provider answered, and as `failed` when none did. The policy's `evaluationDeadline` counts from the time the submission was accepted and covers waiting, retries and restarts together. A retry that could only start after it is not made. A provider is also not asked again when its `Retry-After` is longer than the time left in the current attempt. A submission that no provider answered before the deadline, for example because the gateway was down, ends as `failed`. A single attempt never runs longer than the gateway's own limit (15 minutes by default). An attempt that a graceful shutdown cuts short is released at once and does not count toward the 3-attempt limit. The `attempts` field counts every claim; the `interruptions` field counts the ones a shutdown cut short.
- **Uploaded content (`SCINTX_BLOB_DIR`):** The bytes of a `content` upload are streamed to a file in the blob directory (`data/blobs` locally, `/data/blobs` in containers) so provider adapters can read them. An upload uses a small fixed amount of memory, whatever the file size, so many uploads at once do not grow memory. The file is deleted as soon as its submission reaches `completed`, `partial` or `failed`. It is kept across retries and graceful shutdowns, because the next attempt still needs it. A background sweep (once per minute, and at startup) removes anything a crash left behind.
- **Policy changes:** Policy files are read once, at startup. Each file holds exactly one YAML document. If the default `policies` directory does not exist, the gateway logs a warning and uses only the built-in `baseline-security`; any other missing directory stops startup. The gateway records the policy ID and version when it accepts a submission, but not the rules. If the gateway restarts before the submission finishes, the rules loaded under that ID at that time apply, even if the version differs. If no policy with that ID is loaded, the submission ends as `failed` with an `undetermined` verdict and is not retried; no other policy is used in its place. Compare `policy` on the submission with `policy` in its policy report to detect a changed version. An edit that keeps the same version cannot be detected this way, so change `version` with every edit. To avoid mixed results, let submissions in progress finish before changing policies, and give all replicas the same files. Pinning the full policy is tracked in [#143](https://github.com/eclipse-scintx/scintx/issues/143).
- **Deployment limitations:**
  - Embedded SQLite supports a single gateway container instance; multi-replica deployments require PostgreSQL (`SCINTX_DATABASE_URL=postgres://...`).
  - Multi-replica deployments must also mount one shared volume as the blob directory on every replica. Otherwise a worker on one replica cannot read a file that another replica received.
  - The blob directory has no size quota. Raising `SCINTX_MAX_CONTENT_BYTES` (or `gateway.maxContentBytes`, 64 MiB by default) automatically scales HTTP upload timeouts, worker execution timeouts, and stale-upload cleanup windows; plan disk space on `SCINTX_BLOB_DIR` and upstream reverse-proxy body/timeout limits to match (the gateway logs the active blob budget and derived timeout at startup when `maxContentBytes` exceeds 64 MiB).
  - **The gateway fails closed.** A submission reaches `completed` only when a provider adapter has scanned it. If no adapter supports the artifact, or every provider returns a permanent error, the submission ends as `failed` and is not retried. An error from one provider does not fail the submission when another provider answered: the submission ends as `partial`, and that provider's report is marked `errored`. A `completed` status never appears for an artifact nobody checked, and never when a provider failed.
  - **Only Package URLs are scanned.** The OSV and OSS Index adapters accept a `purl` with an exact version. A `digest` or `content` submission is accepted and stored, but no adapter can scan it yet, so it fails closed. For a `content` upload the file is deleted right away, and the submission record keeps only the SHA-256, size, filename, and media type.
  - **Authentication is off by default.** Set `SCINTX_AUTH_BEARER_TOKEN` (or `SCINTX_AUTH_BEARER_TOKEN_FILE`) before exposing the gateway. The gateway logs a warning at startup when no token is set.
  - **The gateway serves plain HTTP by default.** The bearer token, uploaded files, and scan results then cross the network unencrypted. Before exposing the gateway beyond loopback, either end TLS at a reverse proxy or ingress, or set `SCINTX_TLS_CERT_FILE` and `SCINTX_TLS_KEY_FILE` (or `gateway.tlsCertFile` and `gateway.tlsKeyFile`) to PEM files so the gateway serves HTTPS itself. The key pair loads once at startup, so restart the gateway after you renew the certificate. `scintx health` reads only the environment, so set the TLS variables there, not only in `gateway.yaml`, when the container health check must use HTTPS.

---

## License

Distributed under the Eclipse Public License 2.0 (EPL-2.0).
