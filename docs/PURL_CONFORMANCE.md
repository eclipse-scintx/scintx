# PURL Specification Conformance by Provider

Eclipse SCINTX accepts Package URLs (PURLs) as defined by [`package-url/purl-spec`](https://github.com/package-url/purl-spec). Each provider adapter sends those PURLs to an upstream service. This document lists, provider by provider, where each service does not conform to the PURL specification, and what SCINTX does about it.

Each entry has a stable ID (`OSV-1`, `OSSI-1`, and so on). The conformance tests in `adapter/osv/conformance_test.go` and `adapter/ossindex/conformance_test.go` use the same IDs.

## Overview

SCINTX aims to follow the PURL specification. A client should be able to send any valid PURL and get a correct answer. Many providers do not follow the specification fully, so a valid PURL can match nothing, or match the wrong package. Each adapter therefore translates the PURL into the form its provider understands.

```mermaid
flowchart TB
    subgraph L1["1. Shared Canonical Specification Reference (api/ & adapter/)"]
        direction LR
        A["api.ParsePurl\n(api/purl.go)"] --> B["adapter.ParseVersionedPURL\n(adapter/ecosystems.go)"]
        B --> C["adapter.CanonicalPURL\n+ Qualifier & Registry Rules\n(adapter/purl.go)"]
        S["FIRST CVSS v3.1 / v4.0\n& Package Matching\n(adapter/severity.go, cvss_v4.go)"]
    end

    subgraph L2["2. Provider Conformance Boundary (conformance.go — shrink to zero as providers conform)"]
        direction LR
        subgraph OSV_BOUNDARY["OSV Conformance Boundary (adapter/osv/conformance.go)"]
            O1["adaptPURL(CanonicalPURL)"]
            O2["OSV-1/2: Convert pkg:vscode-extension\nto VSCode / VSCode:open-vsx.org + pub.name\nOSV-3: Fallback Go mixed-case module path\nOSV-4: Require & map Alpine ?distro= to Alpine:vX.Y\nOSV-5: Percent-decode '+' in fallback names"]
            O1 --> O2
        end
        subgraph OSSI_BOUNDARY["OSS Index Conformance Boundary (adapter/ossindex/conformance.go)"]
            I1["adaptPURL(CanonicalPURL)"]
            I2["OSSI-1: Strip safe artifact qualifiers & #subpath;\nfail closed on identifying qualifiers\nOSSI-2: Preserve registry-exact Composer 'v' prefix\nOSSI-3: Decode '%2B' to literal '+' in @version"]
            I1 --> I2
        end
    end

    subgraph L3["3. Canonical Provider Evaluation & Provenance (evaluate.go / normalize.go)"]
        direction LR
        OE["OSV Evaluate\nPOST /v1/query & GET /v1/vulns/{id}\nRecords queryPurl & fallbackQueries"]
        IE["OSS Index Evaluate\nPOST /api/v3/component-report\nRecords queriedCoordinate"]
        REP["Normalized adapter.ProviderReport\n(Findings + Provenance)"]
        OE --> REP
        IE --> REP
    end

    C --> O1
    C --> I1
    O2 --> OE
    I2 --> IE
    S -.-> OE
    S -.-> IE
```

These are the general cases and how SCINTX handles them. The numbered sections below give the details for each provider.

| Where a provider differs from the specification | What SCINTX does |
|---|---|
| It does not ignore qualifiers or the subpath. A PURL that carries them matches nothing. | The adapter removes the qualifiers that only pick a file or build of the same release, and the subpath. |
| It only covers one registry, but a qualifier names another registry, release, or variant. | The adapter refuses the PURL. Removing that qualifier would make the provider answer for a different package. |
| It needs a qualifier to tell packages apart, such as the release of a Linux distribution. | The adapter refuses a PURL without it, and the error says why. |
| It does not know a PURL type, or uses its own name for the ecosystem. | The adapter maps the PURL to the provider's own ecosystem and package name, and queries by those. |
| It compares names in a different letter case than the specification says. | SCINTX keeps the case as submitted. The adapter also tries the other spelling where needed. |
| It compares the version as plain text. A prefix or percent-encoding changes the match. | SCINTX sends the version as submitted and decodes percent-encoding. Send the version as the registry lists it. |

Two rules hold in every case:

- **SCINTX never guesses.** When an adapter cannot translate a PURL safely, it refuses the PURL. That adapter's report is marked `errored` with the reason. The submission ends as `partial` if another provider answered, and as `failed` if none did.
- **The translation is recorded.** Each report's `responseMetadata` shows what was really sent to the provider.

## Contents

- [1. OSV.dev](#1-osvdev)
- [2. Sonatype OSS Index](#2-sonatype-oss-index)
- [3. SCINTX deviations from the PURL specification](#3-scintx-deviations-from-the-purl-specification)

---

## 1. OSV.dev

Endpoint: `POST /v1/query` on `https://api.osv.dev`. Adapter: `adapter/osv`.

| ID | PURL type or feature | Where OSV does not conform |
| :--- | :--- | :--- |
| **OSV-1** | `pkg:vscode-extension` | Advisories carry no `package.purl`, and the name is stored as `<publisher>.<name>` instead of namespace and name. |
| **OSV-2** | `pkg:vscode-extension` case | `package.name` is matched case-sensitively. The specification says publisher and name are not case sensitive. |
| **OSV-3** | `pkg:golang` | The PURL lookup lowercases the module path, but the stored records keep the original case. |
| **OSV-4** | `pkg:apk/alpine` with `?distro=` | The `distro` qualifier is not used. The release is stored only in `package.ecosystem`. |
| **OSV-5** | Percent-encoded names | Name queries take the plain name, not the percent-encoded form used inside a PURL. |

### OSV-1: `pkg:vscode-extension` has no `package.purl`

- **What the specification says.** A VS Code extension is `pkg:vscode-extension/<publisher>/<name>@<version>`. The registry is given by the optional `repository_url` qualifier.
- **What OSV does.** Advisories in the `VSCode` and `VSCode:<registry-url>` ecosystems have no `package.purl`. The extension is stored as `<publisher>.<name>` in `package.name`. A PURL query for a VS Code extension therefore matches no record.
- **What SCINTX does** (`adapter/osv/conformance_vscode.go`). Because OSV does not populate `package.purl` on `VSCode` advisories, SCINTX converts the PURL directly into OSV's `{ecosystem, name, version}` query format instead of sending a `package.purl` request that would always return `{}`. It joins publisher and name with a dot, maps `repository_url` to `VSCode:<url>` (defaulting to `VSCode` for the Visual Studio Marketplace), and records every converted query under `fallbackQueries` in `responseMetadata`.

### OSV-2: `pkg:vscode-extension` names are matched case-sensitively

- **What the specification says.** The publisher and the name are not case sensitive.
- **What OSV does.** It compares `package.name` exactly. It stores some names in mixed case (`CodeInKlingon.git-worktree-menu`) and others in lowercase (`ms-python.python`).
- **What SCINTX does** (`api/purl.go`, `adapter/osv/conformance_vscode.go`). It keeps the case the caller sent, queries that exact name first, and then queries the lowercase name.
- **Limit.** If the caller sends a lowercase PURL for an extension that OSV stores in mixed case, no query can match that record. The original case cannot be recovered from the PURL. Callers should send the publisher and name exactly as the registry shows them.

Reproducer against `api.osv.dev` (covers OSV-1 and OSV-2):

```bash
# 1. PURL query: no record matches.
curl -s https://api.osv.dev/v1/query \
  -d '{"package":{"purl":"pkg:vscode-extension/CodeInKlingon/git-worktree-menu@1.0.9?repository_url=https://open-vsx.org"}}'

# 2. Ecosystem and lowercase name: no record matches.
curl -s https://api.osv.dev/v1/query \
  -d '{"package":{"ecosystem":"VSCode:https://open-vsx.org","name":"codeinklingon.git-worktree-menu"},"version":"1.0.9"}'

# 3. Ecosystem and exact-case name: returns MAL-2025-191158.
curl -s https://api.osv.dev/v1/query \
  -d '{"package":{"ecosystem":"VSCode:https://open-vsx.org","name":"CodeInKlingon.git-worktree-menu"},"version":"1.0.9"}'
```

Suggested fix for OSV.dev:

1. Populate `affected[].package.purl` on `VSCode` advisories (`pkg:vscode-extension/<publisher>/<name>`) and on `VSCode:https://open-vsx.org` advisories (the same PURL with `?repository_url=https://open-vsx.org`).
2. Match `package.name` in the `VSCode` ecosystems without regard to case, as the Visual Studio Marketplace and Open VSX do.

### OSV-3: `pkg:golang` lookup lowercases the module path

- **What the specification says.** `types/golang-definition.json` marks the namespace and name as case sensitive, and also notes that they shall be lowercased. Go module paths themselves are case sensitive.
- **What OSV does.** The PURL lookup lowercases the module path. The stored `Go` records keep the original case (`github.com/Masterminds/vcs`). A PURL query for a module with uppercase letters therefore matches no record. The stored versions also have no leading `v`.
- **What SCINTX does** (`api/purl.go`, `adapter/osv/conformance.go`). It keeps the case of Go module paths. When the PURL query finds nothing and the path has uppercase letters, it queries `ecosystem: "Go"` with the exact path and the version without its leading `v`.
- **Limit.** A Go PURL that the caller already lowercased cannot match a mixed-case record.

Reproducer against `api.osv.dev`:

```bash
# 1. PURL query for a mixed-case Go module: no record matches.
curl -s https://api.osv.dev/v1/query \
  -d '{"package":{"purl":"pkg:golang/github.com/Masterminds/vcs@v1.13.0"}}'

# 2. Ecosystem and exact-case name, version without "v": returns GHSA-6635-c626-vj4r and GO-2022-0414.
curl -s https://api.osv.dev/v1/query \
  -d '{"package":{"ecosystem":"Go","name":"github.com/Masterminds/vcs"},"version":"1.13.0"}'
```

Suggested fixes:

1. **OSV.dev:** Do not lowercase `pkg:golang` module paths in the PURL lookup, or index `package.purl` without regard to case next to the case-sensitive `Go` module path.
2. **`package-url/purl-spec`:** Remove the note that Go namespaces and names shall be lowercased. Go module paths are case sensitive in the Go toolchain. `go.mod` and `proxy.golang.org` escape uppercase letters with `!` instead of folding case.

### OSV-4: `pkg:apk/alpine` does not use the `distro` qualifier

- **What the specification says.** An Alpine package names its release with the `distro` qualifier, for example `pkg:apk/alpine/openssl@1.1.1k-r0?distro=v3.14`.
- **What OSV does.** Its Alpine records store `pkg:apk/alpine/<name>?arch=source` with no `distro` qualifier. The release is stored only in `package.ecosystem` (`Alpine:v3.14`). A PURL query for an Alpine package matches no record, with or without the qualifier.
- **What SCINTX does** (`adapter/osv/conformance.go`). When `distro` is present, it queries `ecosystem: "Alpine:vX.Y"` by name. When `distro` is missing, it rejects the PURL with `unsupported_artifact_input`, because OSV has no release-free Alpine records to query.

Reproducer against `api.osv.dev`:

```bash
# 1. Alpine PURL with ?distro=v3.14: no record matches.
curl -s https://api.osv.dev/v1/query \
  -d '{"package":{"purl":"pkg:apk/alpine/openssl@1.1.1k-r0?distro=v3.14"}}'

# 2. Ecosystem "Alpine:v3.14" and name: returns 10 advisories.
curl -s https://api.osv.dev/v1/query \
  -d '{"package":{"ecosystem":"Alpine:v3.14","name":"openssl"},"version":"1.1.1k-r0"}'
```

Suggested fix for OSV.dev: Map the `distro` qualifier on `pkg:apk/alpine` PURL queries to the matching `Alpine:vX.Y` ecosystem.

### OSV-5: name queries take plain names

- **What the specification says.** Inside a PURL, characters such as `+` are percent-encoded. `libstdc++6` is written `libstdc%2B%2B6`.
- **What OSV does.** `package.name` in an ecosystem and name query is a plain string. It must be `libstdc++6`. This is not a PURL field, so it is a difference in form to handle, not a break of the specification. It matters because OSV-1, OSV-3, and OSV-4 all force SCINTX onto name queries.
- **What SCINTX does** (`adapter/osv/conformance.go`). It percent-decodes the name and the version before it sends an ecosystem and name query.

---

## 2. Sonatype OSS Index

Endpoint: `POST /api/v3/component-report` on `https://api.guide.sonatype.com`. Adapter: `adapter/ossindex`.

| ID | PURL type or feature | Where OSS Index does not conform |
| :--- | :--- | :--- |
| **OSSI-1** | Qualifiers and subpath | A coordinate that carries `?qualifiers` or `#subpath` does not match its component. |
| **OSSI-2** | `pkg:composer` versions | A version matches only in the exact form Packagist lists it, with or without a leading `v`. |
| **OSSI-3** | Percent-encoded `+` in versions | Not reproduced. For Go, `%2B` and `+` give the same result. |

The entries below were checked against the live Sonatype Guide API on 2026-11-28. The legacy endpoint (`https://ossindex.sonatype.org`) was not checked and may behave differently.

### OSSI-1: qualifiers and subpath are not ignored

- **What the specification says.** Qualifiers and the subpath are optional parts of a PURL. A service that accepts PURLs should accept them. Some qualifiers only add detail (`type=jar`). Others help identify the package: `repository_url` names a non-default registry (see OSV-1), and `distro` names a release (see OSV-4).
- **What OSS Index does.** A coordinate that carries any qualifier or a subpath matches nothing. `pkg:maven/org.apache.commons/commons-text@1.9` returns CVE-2022-42889. The same coordinate with `?type=jar`, with `?repository_url=https://repo.maven.apache.org/maven2`, or with `#sub` returns no vulnerabilities.
- **What SCINTX does** (`adapter/ossindex/conformance.go`, `adapter/ossindex/evaluate.go`). It looks at each qualifier before it removes any:
  - A qualifier that only picks a file or build of the same release is removed. Examples are `type`, `classifier`, `arch`, `platform`, and `file_name`.
  - `repository_url` is removed only when it names the default registry of the PURL type, which OSS Index covers. Examples are `registry.npmjs.org` for npm and `pypi.org` for PyPI.
  - Any other qualifier is refused with `unsupported_artifact_input`. That includes a `repository_url` for another registry, `epoch`, `channel`, and unknown qualifiers. Removing one of those would make OSS Index answer for a different package.
  - The subpath is removed. It names a path inside the package, and advisories are filed per package.
  - The coordinate that was sent is recorded as `queriedCoordinate` in the report's `responseMetadata`.

Reproducer against `api.guide.sonatype.com`:

```bash
# 1. Plain coordinate: returns CVE-2022-42889.
curl -s -u "guide:$SCINTX_OSSINDEX_TOKEN" -H "Content-Type: application/json" \
  https://api.guide.sonatype.com/api/v3/component-report \
  -d '{"coordinates":["pkg:maven/org.apache.commons/commons-text@1.9"]}'

# 2. Same coordinate with a qualifier: the report lists no vulnerabilities.
curl -s -u "guide:$SCINTX_OSSINDEX_TOKEN" -H "Content-Type: application/json" \
  https://api.guide.sonatype.com/api/v3/component-report \
  -d '{"coordinates":["pkg:maven/org.apache.commons/commons-text@1.9?type=jar"]}'
```

### OSSI-2: Composer versions match only as Packagist lists them

- **What the specification says.** The version is passed as the ecosystem writes it.
- **What OSS Index does.** It compares a Composer version exactly. Some packages are listed with a leading `v` and some without, and only the listed form matches:
  - `pkg:composer/laravel/framework@v8.0.0` returns 10 advisories. `@8.0.0` returns none.
  - `pkg:composer/guzzlehttp/guzzle@7.4.0` returns 9 advisories. `@v7.4.0` returns none.
- **What SCINTX does** (`adapter/ossindex/evaluate.go`). It sends the version exactly as submitted. An earlier version of the adapter removed the leading `v`, which made `laravel/framework@v8.0.0` look clean.
- **Limit.** The caller must send the version as Packagist lists it. `composer.lock` records that form.
- **Go is not affected.** For `pkg:golang` the API accepts a version with or without `v`. `golang.org/x/text@v0.3.7` and `@0.3.7` return the same advisories.

Reproducer against `api.guide.sonatype.com`:

```bash
# 1. Version as Packagist lists it: returns 10 advisories.
curl -s -u "guide:$SCINTX_OSSINDEX_TOKEN" -H "Content-Type: application/json" \
  https://api.guide.sonatype.com/api/v3/component-report \
  -d '{"coordinates":["pkg:composer/laravel/framework@v8.0.0"]}'

# 2. Same release without the "v": the report lists no vulnerabilities.
curl -s -u "guide:$SCINTX_OSSINDEX_TOKEN" -H "Content-Type: application/json" \
  https://api.guide.sonatype.com/api/v3/component-report \
  -d '{"coordinates":["pkg:composer/laravel/framework@8.0.0"]}'
```

### OSSI-3: `%2B` in the version (not reproduced)

- **What the specification says.** A `+` in a version is percent-encoded as `%2B` in the canonical form, for example `v3.2.0%2Bincompatible`.
- **What OSS Index does.** For Go, the live API gives the same result for `%2B` and for a literal `+`. It echoes the coordinate back with `%2B`. An earlier note in this project said that only the literal `+` matches and that `jwt-go@3.2.0+incompatible` returns CVE-2020-26160. Neither could be reproduced: every form of that coordinate returned no vulnerabilities. Other ecosystems were not checked.
- **What SCINTX does** (`adapter/ossindex/evaluate.go`). It still sends `+` instead of `%2B` in the version. This is harmless for Go and is kept as the safer form for ecosystems that were not checked.

Suggested fixes for Sonatype OSS Index:

1. Ignore qualifiers that do not identify the package, and the subpath, when looking up a component.
2. Match Composer versions with or without a leading `v`, as it already does for Go.

---

## 3. SCINTX deviations from the PURL specification

SCINTX itself differs from `package-url/purl-spec` in three places. All three are in `api.CanonicalPurl` (`api/purl.go`). Each one exists so that a provider can still match the package.

1. **`golang`.** `golang-definition.json` notes that the namespace and name shall be lowercased. SCINTX keeps the case, because Go module paths are case sensitive in Go and in OSV's stored records. See OSV-3. OSS Index lowercases Go paths itself, so keeping the case does no harm there.
2. **`vscode-extension`.** `vscode-extension-definition.json` says the publisher and name are not case sensitive. SCINTX keeps the case, so the OSV adapter can query the exact name first and the lowercase name second. See OSV-2.
3. **`pypi`.** `pypi-definition.json` folds `.` as well as `_` into `-`. SCINTX replaces `_` with `-` and keeps `.`, so a package such as `zope.interface` keeps its dot when it is sent to a provider.
