# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- End-to-end M2-1 submission workflow:
  - Provider dispatch filters adapters by schema version, declared capability
    and digest coverage, and policy `capabilities`, `requested`, `allowlist`,
    `denylist`, and `evaluationDeadline` (#115).
  - Terminal submission completion `reason` (`all_providers_completed`,
    `partial_provider_failure`, `all_providers_failed`,
    `unsupported_artifact`, `no_providers_configured`, `execution_timeout`,
    `max_attempts_exceeded`, `internal_error`) (#116).
  - Normalized `ProviderReport` results (`api/report.go`,
    `schema/provider-report.schema.json`) preserving finding identifiers,
    severity, provider provenance, and backfilled capability/check statuses
    (#117).
  - Immutable `AggregateReport` (`GET /v1/submissions/{id}/aggregate-report`,
    `schema/aggregate-report.schema.json`) and YAML policy evaluation
    (`policies/baseline-security.yaml`, `SCINTX_POLICIES_DIR`,
    `SCINTX_DEFAULT_POLICY`) producing a `PolicyReport`
    (`GET /v1/submissions/{id}/policy-report`,
    `schema/policy-report.schema.json`) with `policyVerdict` (`satisfied`,
    `violated`, `undetermined`), `evidenceStatus` (`complete`, `partial`,
    `unavailable`), and rule/finding evidence (#118, #119).
  - Deterministic end-to-end workflow demonstration (`make demo`,
    `scripts/demo.sh`, `test/e2e/cmd/fixture-server`) exercising submission,
    multi-provider dispatch, normalized reports, aggregate report, and
    `satisfied`, `violated`, and `undetermined` policy decisions against
    recorded OSV and OSS Index fixtures by default (`test/e2e/testdata/`),
    with `SCINTX_DEMO_LIVE=1` for live providers and `SCINTX_DEMO_URL` for
    external gateway environments (#120, #48).
  - Provider adapter integration in the reference environment (`#48`):
    `SCINTX_OSV_BEARER_TOKEN_FILE` and `SCINTX_OSSINDEX_TOKEN_FILE` secret-file
    support (`adapter.ResolveSecretEnv`, `osv.ConfigFromEnv`,
    `ossindex.ConfigFromEnv`), recorded OSV and OSS Index fixtures in
    `test/e2e/testdata/` (supporting `{ecosystem, name, version}` queries and
    `GET /v1/vulns/{id}` hydration), and documented adapter coverage and gaps
    in `docs/CONFORMANCE.md`.
  - Docker Compose reference environment (`#49`): `compose.yaml` starts the
    gateway, PostgreSQL, and a fixture server with health checks and
    dependency ordering. Live provider access stays off unless
    `compose.live.yaml` is added. `make compose-check` starts the
    environment, runs the reference workflow, and tears it down.
  - Automated tests for the core reference workflow (`#51`): `go test ./test/e2e`
    covers submission, provider dispatch, status transitions, normalized
    results, each policy decision and the rule that produced it, provider
    failure, unsupported artifacts, and duplicate submission. CI runs these
    tests in the `test` job.
- `make formal` model-checks with TLA+ (TLC 1.7.4, needs Java 11 or later)
  how gateway workers claim, lease, fence, retry, and finish a submission
  (`formal/tla/leases`), how they sleep, wake, and stop (`formal/tla/pool`),
  and how uploaded bytes are stored, read, and deleted
  (`formal/tla/content`). CI runs it. Each mutant config switches off one guard of the code.
  The check fails if a mutant passes, so every rule is shown to break
  without the guard it depends on.
- Package URLs are parsed and canonicalized exactly as the specification
  (ECMA-427 and the registered type definitions) says. The official
  `package-url/purl-spec` test vectors now run in the test suite. Earlier
  builds differed in several places. What a client can see:
  - `:` is no longer percent-encoded (`1:2.4.47-2`, not `1%3A2.4.47-2`).
  - npm names keep their letter case. `vscode-extension` publisher, name, and
    version are lowercased. PyPI names fold `.` into `-` (`zope-interface`).
  - A space written as `%20`, an empty qualifier value, a subpath with
    leading or trailing `/`, and an `@` inside a name are accepted.
  - Type rules are enforced at submission: a required or prohibited
    namespace, a required qualifier (`julia`, `swid`), and `+` in a type
    now answer `422`.
- The gateway no longer refuses Package URLs that the specification allows.
  Three input limits of its own are gone:
  - There is no 2048-byte length limit. The request size limit (1 MiB for a
    JSON body or a multipart text field) is what bounds a PURL now.
  - A percent-encoded control character, such as `%0A`, is accepted. The
    canonical PURL keeps it percent-encoded.
  - A namespace or name segment that is `.` or `..` is accepted and kept.
  In a subpath, `.` and `..` segments are now discarded instead of refused,
  as "How to parse a PURL" says. Percent-encoded bytes that are not valid
  UTF-8, such as `%FF`, are refused.
- `artifact.submittedPurl` in submission responses. It holds the PURL as the
  client wrote it, and is only present when the canonical `artifact.purl` is
  a different string. A create request that sends it is rejected.
- The OSV adapter refuses a PURL with a qualifier that OSV.dev ignores, such
  as a `repository_url` for a private registry. Before, it returned the
  findings of the public package with the same name. It also rewrites
  `?distro=debian-<n>` to the form OSV.dev understands.
- CVSS v2.0 vectors are scored, so advisories that carry only a v2.0 vector
  get a severity. CVSS v3.0 and v3.1 vectors with Temporal or Environmental
  metrics are rated by the score that includes them, as v4.0 vectors with
  Threat or Environmental metrics already were. Findings from such vectors
  can show a different severity than before.
- When one OSV record carries ratings that disagree, the provider's own label
  wins (GitHub, Ubuntu, Debian), then the newest CVSS version. Before, the
  highest rating won. Findings can show a lower severity than before. All
  ratings stay in the finding's metadata.
- CVSS vectors are read strictly. A vector with a repeated or unknown metric,
  an unknown value, a missing Base metric, or (in v2.0 and v4.0) metrics out
  of order gives no severity. A score of `NaN` is refused. Before, such
  input was given a guessed severity.
- Submission status `partial`. A submission ends as `partial` when at least
  one provider adapter produced a report and at least one failed. The good
  reports are kept, and the failed adapter's report is marked `errored`.
  Before, one failing adapter ended the whole submission as `failed`.
  Clients that wait for a final status must now also accept `partial`.
- Blob storage for `content` uploads (`SCINTX_BLOB_DIR` / `storage.blobDir`,
  default `data/blobs`). Uploads are streamed to disk with constant memory,
  kept only until their submission is `completed` or `failed`, and swept
  after a crash.
- Containerized HTTP gateway (`scintx serve`) with `POST /v1/submissions`,
  `GET /v1/submissions/{id}`, `/healthz`, `/readyz`, and the built-in
  `scintx health` probe for distroless containers.
- Fail-closed validation for exclusive artifact inputs (`purl`, structured
  `digest` with `algorithm` and `value`, or streamed `content` upload).
- Persistent SQLite and PostgreSQL submission stores (`SCINTX_DATABASE_URL`)
  with lease-based work claiming, exponential retry backoff, and concurrent
  worker pool (`SCINTX_WORKERS`).
- Optional inbound Bearer token authentication (`SCINTX_AUTH_BEARER_TOKEN`
  and `*_FILE` secret mounts).
- JSON Schema 2020-12 documents (`schema/`), deterministic offline demo
  (`make demo`), and CI workflows.
- CI now builds the container image, starts it, and waits until the image's
  own `HEALTHCHECK` (`/scintx health`, run inside the container) reports
  healthy. Before, nothing built the image, so a broken `Dockerfile` or
  `.dockerignore` could not be seen. Run it locally with `make image-check`.
- EPL-2.0 license.

### Fixed

- The database holds the provider reports of a submission once. They used to be
  stored a second time inside the aggregate report. API responses are the same.
- A policy's `evaluationDeadline` counts from the time a submission is accepted
  and covers all retries. Every attempt used to get the full time again. A retry
  that could only start after the deadline is not made.
- A policy rule whose conditions on `f.type` can never hold, such as
  `f.type == "malware"` under `vulnerabilities`, is refused at startup. The rule
  never matched, so it let every artifact pass.
- A PURL version that names no fixed release, such as `latest` or `1.x`, is
  refused with `unsupported_artifact_input`, like a version range.
- An Alpine `distro` with a patch number, such as `alpine-3.14.2`, is looked up
  as `v3.14`. OSV has no records under the longer name, so vulnerable packages
  looked clean. A `distro` that names no release, such as `edge`, is refused.
- `make demo` ignores `SCINTX_DATABASE_URL_FILE`. It used to open that database
  and scan the submissions waiting there with recorded fixtures.
- An annotation rule that could not be evaluated is listed in
  `unresolvedRules`, and the evidence is not `complete`. It used to be left out.
  It does not change the verdict, so a `satisfied` report can list one.
- The gateway logs a warning when the default `policies` directory is missing
  and only the built-in policy is loaded.
- A policy file with more than one YAML document is refused at startup. Only
  the first document used to be read.
- Aggregate reports state what happened: each provider run has its own start
  time and duration, and `evaluationDeadlineMs` is the deadline of the policy.
  When the policy excludes every provider that supports an artifact,
  the submission fails with `no_providers_configured`, not
  `unsupported_artifact`.
- A gateway forgets the provider results it keeps between retries when another
  gateway finishes the submission. They used to stay in memory until restart.
- A policy with an `evaluationDeadline` under `1ms` is refused at startup.
- A policy rule that compares a severity, finding type, status or error code
  with a value that does not exist, such as `"Critical"`, is refused at
  startup. The rule never matched, so it let every artifact pass.
- A policy rule that names a check under the wrong capability, such as
  `vulnerabilities.checks["malware"]`, is refused at startup. No provider could
  ever evaluate it.
- `evidenceStatus` is `complete` only when every capability the policy declares
  was scanned. `baseline-security` now declares only `threats` and
  `vulnerabilities`. It used to list `health`, `licenses` and `integrity` too,
  which no provider covers, and still report `complete`.
- `evidenceStatus` is `partial` when the policy requests a provider that the
  gateway does not have. It used to be `complete`.
- A submission whose policy is no longer loaded ends as `failed` with an
  `undetermined` verdict. It used to be judged by the default policy, which
  could be weaker. The `capabilities` in its aggregate report are empty.
- The gateway loads policy files once. It used to load them a second time and
  switch to the built-in policy without a message if that failed.
- A submission that fails with `max_attempts_exceeded` is evaluated with its own
  policy. Its report used to list the rules of `baseline-security`.
- `make compose-check` runs in its own Compose project. Its cleanup used to
  delete the volumes of a reference environment that was already running.
- The Compose gateway is published on `127.0.0.1` only, unless
  `SCINTX_COMPOSE_BIND` is set, and it uses `SCINTX_AUTH_BEARER_TOKEN`. It used
  to listen on every interface and ignore the token.
- A submission that nothing scanned is never `satisfied`. A custom policy whose
  rules look only at statuses or provider runs used to pass it.
- A JSON request that repeats a field, in any letter case, is refused with
  `400`. The last value used to win.
- A malformed multipart `mediaType` is always refused with `422`, and error
  details are cut to 512 bytes.
- A selected provider that refuses an artifact with
  `unsupported_artifact_input` now counts as an incomplete provider run in
  policy evaluation. Earlier the run was ignored, so a `partial` submission
  could end as `satisfied` with `complete` evidence. Under
  `baseline-security` it now ends as `violated` by `provider-run-incomplete`.
- The aggregate report of a submission that fails with
  `max_attempts_exceeded` names the gateway that wrote it, not a fixed
  `gateway-001`.
- An empty `policy` is refused with `422` in any letter case (`"Policy": ""`
  used to select the default policy), and the error for an unknown policy
  quotes at most 64 characters of it.

### Security

- Fail closed when no provider adapter is configured. Before, a submission
  reached `completed` although nothing had scanned it. Now it ends as
  `failed` with the error `no provider adapters are configured; the artifact
  was not scanned`, and it is not retried. `completed` will only appear once
  an adapter has really run.
- Fail closed on an artifact field that is sent without a value (`""`, only
  spaces, or JSON `null`). Before, an empty `purl` next to a `digest` or a
  file was dropped without a word and the request was accepted. Now the
  answer is `422`, as `schema/artifact.schema.json` already demanded.
- Require Go 1.26.10 (was 1.26.0) to pick up the fix for the compromised
  eMudhra intermediate CA keys (Oct 2026). CI reads the version from `go.mod`.
- The `configRevision` log value no longer includes the database DSN, which
  can hold a password.
- Bearer authentication now accepts the `Bearer` scheme in any letter case
  (RFC 7235).
- Hash bearer tokens with SHA-256 before `subtle.ConstantTimeCompare` so
  authentication timing does not leak the configured token length.
- The gateway can serve HTTPS itself. Set `SCINTX_TLS_CERT_FILE` and
  `SCINTX_TLS_KEY_FILE` (or `gateway.tlsCertFile` and `gateway.tlsKeyFile`)
  to PEM files. Setting only one of them stops startup, and so does a key
  pair that cannot be read. `scintx health` probes over HTTPS when
  `SCINTX_TLS_CERT_FILE` is set. Without these settings the gateway still
  serves plain HTTP, for loopback or a reverse proxy that ends TLS.
- The startup warning for a large `maxContentBytes` no longer shows a wrong
  `activeBlobBudgetBytes` for huge settings. The value now stops at the
  largest 64-bit integer instead of wrapping around to a negative number.

### Changed

- The level word in a log line is colored when stderr is a terminal: green
  for info, yellow for a warning, red for an error. `NO_COLOR`, `TERM=dumb`,
  a pipe, or a file leaves the line plain.
- Startup logs now say the gateway is starting, the configuration it
  resolved (config file or defaults, listen address, workers, upload limit,
  storage, auth), each provider adapter, and the address it is listening
  on. A database password and the bearer token are not written to the log.
- A scan that finished is no longer marked `failed` because one save of its
  result went wrong on the last try. Before, the row stayed `running`, and
  the next claim found no try left and failed it with `submission exceeded
  maximum execution attempts`. Now the worker retries the save while its
  lease still holds, so a brief database error does not even cost a rerun.
- An accepted upload no longer loses its bytes when its submission row is
  written more than 5 minutes after the file's last byte (a slow database,
  or a client that sends other form fields slowly). The blob sweeper's
  grace now counts from when the bytes are stored, and the row write has a
  one-minute deadline. Before, the sweeper could delete the bytes and the
  scan failed with `submission execution failed`.
- A failed row write for an upload no longer deletes the bytes at once. The
  database can report an error for a row it did write, and that submission
  then ran without its file and failed. The blob sweeper removes the bytes
  after 5 minutes if the row does not exist. A client told `500` may find
  that its submission ran anyway.
- Lease renewals only move a lease forward, so a heartbeat that arrives late
  can no longer shorten it. Retry backoff uses the new `Store.DelayRetry`.
- On PostgreSQL, lease times come from the database clock. Gateways only
  send durations, so gateway clocks that disagree no longer matter.
- Updated `ArtifactInput` to use structured `Digest` (`algorithm` and `value`),
  `contentMeta` JSON key, and `OpenContent` stream reader callback (#68, #70).
- An idle gateway now looks for work once per second, with one timer for
  the whole gateway. Before, every worker looked every 100 ms (160 empty
  database transactions per second with 16 workers). New submissions still
  start at once. A retry, or work taken over from a dead worker, can start
  up to one second later than before.
- `make check` now runs `golangci-lint` (also `make lint`). CI installed the
  linter before but never ran it. The CI pin moved from v2.2.1 to v2.15.0,
  because v2.2.1 cannot check a Go 1.26 module.
- `docker build` only sends the Go sources and `gateway.yaml` to the builder
  (`.dockerignore` is now an allow list).

[Unreleased]: https://github.com/eclipse-scintx/scintx/commits/HEAD
