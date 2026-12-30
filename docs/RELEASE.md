# Release Process

This document describes how [Eclipse SCINTX](https://github.com/eclipse-scintx/scintx) versions, verifies, tags, and publishes releases under the [Eclipse Foundation Development Process](https://www.eclipse.org/projects/dev_process/).

---

## 1. Versioning and Compatibility

SCINTX follows [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html) (`MAJOR.MINOR.PATCH`) and tags releases in Git as `v<MAJOR>.<MINOR>.<PATCH>` (for example `v0.1.0`). While in `0.y.z` during Eclipse incubation, minor releases may introduce breaking changes as the standard stabilizes; every breaking or user-visible change is recorded in [CHANGELOG.md](../CHANGELOG.md).

Three version surfaces are tracked separately:

| Surface | Where it is defined | Compatibility rule |
| :--- | :--- | :--- |
| **Gateway release** | `internal/config/config.go` (`Default().Gateway.Version`), `gateway.yaml` (`gateway.version`), and the Git tag `v<MAJOR>.<MINOR>.<PATCH>` | Incremented on each gateway release (`MAJOR`, `MINOR`, or `PATCH`). |
| **HTTP API and payload schema** | `api.SchemaVersionV1` (`"1"`), `/v1/...` HTTP routes, and JSON Schema 2020-12 files in `schema/` | Additive optional fields and new capabilities keep the same `schemaVersion`. Removing or renaming fields, changing types, or altering status/verdict semantics requires a new `schemaVersion` and API path version. |
| **Provider adapter** | `AdapterVersion` and `SupportedSchemaVersion` on each adapter's `AdapterDescriptor` (`adapter/osv`, `adapter/ossindex`) | Incremented when an adapter's upstream integration or conformance logic changes while still emitting the declared `SupportedSchemaVersion`. |

---

## 2. Pre-Release Checklist

Before cutting a release from `main`, verify that the candidate tree satisfies all project, security, and Eclipse intellectual property requirements:

1. **License headers and IP due diligence:**
   - Every Go source file (`*.go`) and shell script (`scripts/*.sh`) carries the `SPDX-License-Identifier: EPL-2.0` header (`./scripts/headers.sh`, with exclusions in `scripts/license-exclusions.txt`).
   - [DEPENDENCIES](../DEPENDENCIES) matches `go.mod` and lists only EPL-2.0-compatible third-party modules cleared under the [Eclipse Committer Due Diligence Guidelines](https://www.eclipse.org/legal/committer-guidelines/):
     ```sh
     go install github.com/google/go-licenses@latest
     go-licenses report ./... --ignore github.com/eclipse-scintx/scintx | sort
     ```
   - [LICENSE](../LICENSE) and [NOTICE.md](../NOTICE.md) are up to date.
2. **Quality and schema checks:**
   - `make check` passes (`gofmt`, SPDX headers, `go vet`, `golangci-lint`, `go test -race ./...`, and JSON Schema validation in `scripts/validate-schemas.py`).
   - PostgreSQL store tests pass (`SCINTX_TEST_POSTGRES_URL` in [ci.yml](../.github/workflows/ci.yml)).
   - Stored Package URL type definitions match `api/purl_types_gen.go` (`./scripts/gen-purl-types.sh`).
3. **Formal verification (when present on the branch):**
   - `make formal` (`./scripts/formal.sh`) passes all TLA+ models in `formal/tla/` and rejects every mutant configuration with TLC. Run it with `FORMAL_SLOW=1` to include the larger configurations that CI skips.
4. **Reproducible container image and health probe:**
   - Base images in [Dockerfile](../Dockerfile) (`golang` builder and `gcr.io/distroless/static-debian12:nonroot` runtime) are pinned by SHA-256 digest, and the binary builds with `CGO_ENABLED=0 -trimpath -ldflags="-s -w -buildid="`.
   - `make image-check` (`./scripts/image-check.sh`) builds the image, starts the container as `65532:65532`, and confirms the in-container `/scintx health` `HEALTHCHECK` reaches `healthy`.
   - `make demo` (`./scripts/demo.sh`) completes end-to-end startup, submission, polling, and `422` validation checks.
   - `make compose-check` (`./scripts/compose-check.sh`) starts the Compose reference environment, runs that workflow against it, and tears the environment down.
5. **Security workflows on `main`:**
   - Secret scanning ([trufflehog.yml](../.github/workflows/trufflehog.yml)), GitHub Actions security linting ([zizmor.yml](../.github/workflows/zizmor.yml)), and OpenSSF Scorecard ([scorecard.yml](../.github/workflows/scorecard.yml)) are green.

---

## 3. Cutting a Release

### Step 1: Prepare the release pull request

On a branch created from `main`:

1. Set the target version (for example `0.1.0`) in `internal/config/config.go` and `gateway.yaml`.
2. Update [CHANGELOG.md](../CHANGELOG.md):
   - Move the entries under `## [Unreleased]` into a new section `## [<MAJOR>.<MINOR>.<PATCH>] — YYYY-MM-DD` organized under `Added`, `Changed`, `Fixed`, and `Security`.
   - Update the comparison links at the bottom of `CHANGELOG.md`.
3. Update [DEPENDENCIES](../DEPENDENCIES) if any Go module versions changed since the last release.
4. Run `make check`, `make image-check`, and `make compose-check`.
5. Commit with sign-off and a verified signature (`git commit -s -S`), open a pull request targeting `main`, and merge it following the review policy in [docs/REVIEW.md](REVIEW.md) (`eclipsefdn/eca` passing and committer approval).

### Step 2: Tag the release commit

From a clean checkout of the merged release commit on `main`, create and push a signed annotated tag:

```sh
git checkout main
git pull --ff-only origin main
git tag -s v0.1.0 -m "Eclipse SCINTX v0.1.0"
git push origin v0.1.0
```

Every release tag must use a verified signature (`-s`) from a SCINTX committer. Do not move or force-push a published release tag; if a defect is found after tagging, publish the next patch version.

### Step 3: Publish the GitHub Release and SBOM

1. Create a GitHub Release for tag `v<MAJOR>.<MINOR>.<PATCH>` on [eclipse-scintx/scintx](https://github.com/eclipse-scintx/scintx/releases):
   - Copy the corresponding section from [CHANGELOG.md](../CHANGELOG.md) as the release notes.
   - Mark `-rc` tags as pre-releases.
2. Confirm that the [SBOM workflow](../.github/workflows/sbom.yml) succeeds:
   - Publishing a release triggers `.github/workflows/sbom.yml` automatically (it can also be run via `workflow_dispatch` with `version: v<MAJOR>.<MINOR>.<PATCH>`).
   - The workflow verifies SHA-256 checksums for `cyclonedx-gomod` and `cyclonedx-cli`, checks out the exact release tag (`fetch-depth: 0`), builds a CycloneDX 1.6 application SBOM (`bom.json`) for `./cmd/scintx` (`GOOS=linux GOARCH=amd64`), validates it against the CycloneDX schema, and uploads `sbom-scintx-gateway` as a workflow artifact.
   - Download `bom.json` from the workflow run and attach it to the GitHub Release assets. Once Dependency-Track upload permissions are active for `scintx-gateway`, the isolated `upload` job in `sbom.yml` also publishes `bom.json` to the Eclipse Foundation Dependency-Track instance via OIDC.
3. Record the release on the [Eclipse SCINTX project page](https://projects.eclipse.org/projects/technology.scintx) in accordance with the [Eclipse Project Handbook](https://www.eclipse.org/projects/handbook/#release) (including an Eclipse Release Review when required for a major or graduation release).

---

## 4. Security Fix Releases

Suspected vulnerabilities are reported and triaged privately under [.github/SECURITY.md](../.github/SECURITY.md) and the [Eclipse Foundation Vulnerability Reporting Policy](https://www.eclipse.org/security/policy/) in coordination with the Eclipse Foundation Security Team.

When a fix is ready for coordinated disclosure:

1. Land the fix and regression test on `main`.
2. Cut a `PATCH` release (`v<MAJOR>.<MINOR>.<PATCH>`) following Steps 1–3 above, documenting the fix and any CVE/GHSA advisory identifiers under `### Security` in [CHANGELOG.md](../CHANGELOG.md).
3. Publish the updated GitHub Release and CycloneDX SBOM so downstream consumers and Dependency-Track receive the patched bill of materials.

---

## 5. References

- [Eclipse Foundation Development Process](https://www.eclipse.org/projects/dev_process/)
- [Eclipse Project Handbook: Releases](https://www.eclipse.org/projects/handbook/#release)
- [Eclipse Committer Due Diligence Guidelines](https://www.eclipse.org/legal/committer-guidelines/)
- [Eclipse Security Handbook: SBOM](https://eclipse-csi.github.io/security-handbook/sbom/howto.html)
- [Eclipse Foundation Vulnerability Reporting Policy](https://www.eclipse.org/security/policy/)
- [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
- [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html)
