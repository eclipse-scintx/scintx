# Specification Conformance

Eclipse SCINTX follows a strict architectural principle for specification conformance:

1. **Specification logic is shared.** Industry specifications—such as Package URL ([`package-url/purl-spec`](https://github.com/package-url/purl-spec)), FIRST.org CVSS v3.0 / v3.1 / v4.0, and the OpenSSF OSV schema—are implemented once in shared canonical packages (`api/` and `adapter/`).
2. **Adapter conformance logic is explicitly delineated.** Upstream providers frequently deviate from industry specifications in the inputs they accept or the responses they return. Rather than mixing provider quirks into shared packages or scattering workarounds across HTTP client code, each adapter isolates provider-specific logic in a dedicated conformance layer (`adapter/<provider>/conformance.go` and response normalizers) whose sole job is to **conform the adapter to the shared specification**.

We structure the codebase and this document this way so it is immediately clear where each provider deviates from the canonical specification. Isolating every deviation in one place—with a stable ID, a live reproducer, and a suggested upstream fix—helps providers identify where they are non-conformant and encourages them to support the canonical specification natively. As a provider adopts the specification natively, the corresponding rule in `conformance.go` can simply be removed without touching the shared specification logic.

```mermaid
flowchart TD
    A["Shared Specification Logic\n(api/, adapter/)"] --> B{"Adapter Conformance Boundary\n(adapter/<provider>/conformance.go)"}
    B -- "Provider conforms to spec" --> C["Pass Through Directly"]
    B -- "Provider deviates (safe to adapt)" --> D["Conform Provider to Spec\nRecord adaptation in report"]
    B -- "Provider deviates (unsafe to guess)" --> E["Fail Closed\nReport exact conformance gap"]
    C --> F["Spec-Conformant Output"]
    D --> F
```

## Architectural Delineation

| Specification | Shared Specification Logic (`api/`, `adapter/`) | Adapter Conformance Logic (`adapter/<provider>/`) |
| :--- | :--- | :--- |
| **Package URL (`purl-spec`)** | `api/purl.go`, `api/purl_norm.go`, `adapter/purl.go`, `adapter/ecosystems.go` (validated by `api/purl_spec_conformance_test.go`) | `adapter/osv/conformance.go`, `adapter/osv/conformance_vscode.go`, `adapter/ossindex/conformance.go` (validated by `conformance_test.go`) |
| **CVSS v3.0 / v3.1 / v4.0 & Severity** | `adapter/severity.go`, `adapter/cvss_v4.go`, `adapter/cvss_v4_table.go` (validated by `adapter/cvss_v4_test.go`) | `adapter/osv/severity.go`, `adapter/ossindex/normalize.go` (maps provider-specific fields, vector-only entries, and multi-package advisories to the shared scale) |
| **Advisory & Report Provenance** | `adapter/report.go`, `adapter/types.go`, `adapter/CoordinateMatchesArtifact` | `adapter/osv/normalize.go`, `adapter/ossindex/normalize.go`, `adapter/ossindex/client.go` (filters withdrawn advisories, verifies coordinate alignment, and preserves provenance) |

Two rules hold across every conformance boundary:

- **SCINTX never guesses.** When an adapter cannot conform a provider's input or output to the specification safely, it fails closed. That adapter's report is marked `errored` with the reason. The submission ends as `partial` if another provider answered, and as `failed` if none did.
- **Every adaptation is recorded.** Each report's `responseMetadata` records the exact query or coordinate adaptation sent to the provider.

---

## Package URL (`purl-spec`) Conformance by Provider

A client should be able to send any valid PURL and get a correct answer. Many providers do not follow `package-url/purl-spec` fully, so a valid PURL can match nothing, or match the wrong package. Each adapter's `conformance.go` (`adaptPURL`) translates the canonical PURL into the form its provider understands, or fails closed when a safe translation is impossible.

Each entry below has a stable ID (`OSV-1`, `OSSI-1`, and so on). The conformance tests in `adapter/osv/conformance_test.go` and `adapter/ossindex/conformance_test.go` use the same IDs.

| Where a provider differs from the specification | What SCINTX does |
|---|---|
| It does not ignore qualifiers or the subpath. A PURL that carries them matches nothing. | The adapter removes the qualifiers that only pick a file or build of the same release, and the subpath. |
| It only covers one registry, but a qualifier names another registry, release, or variant. | The adapter refuses the PURL. Removing that qualifier would make the provider answer for a different package. |
| It needs a qualifier to tell packages apart, such as the release of a Linux distribution. | The adapter refuses a PURL without it, and the error says why. |
| It does not know a PURL type, or uses its own name for the ecosystem. | The adapter maps the PURL to the provider's own ecosystem and package name, and queries by those. |
| It compares names in a different letter case than the specification says. | SCINTX keeps the case as submitted. The adapter also tries the other spelling where needed. |
| It compares the version as plain text. A prefix or percent-encoding changes the match. | SCINTX sends the version as submitted and decodes percent-encoding. Send the version as the registry lists it. |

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
| **OSSI-3** | `pkg:golang` `+incompatible` versions | Go module versions carrying `+incompatible` (`%2Bincompatible`) do not match because OSS Index indexes Go versions by their raw Git tag without `+incompatible`. |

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

### OSSI-3: `pkg:golang` `+incompatible` versions do not match

- **What the specification says.** Go module PURLs record the Go module version (`go.mod` / `proxy.golang.org`), which appends `+incompatible` (percent-encoded as `%2Bincompatible` in a canonical PURL) to pre-module or major-v2+ tags of repositories without a `go.mod` file.
- **What OSS Index does.** OSS Index indexes Go modules by their raw Git tag without `+incompatible`. When a coordinate carries `+incompatible` or `%2Bincompatible`, OSS Index returns `description: null` and no vulnerabilities. (By contrast, in ecosystems where `+` is part of the upstream registry version itself—such as Cargo's `pkg:cargo/openssl-src@111.15.0%2B1.1.1k`—OSS Index matches `%2B` natively and echoes the coordinate with `%2B`.)
- **What SCINTX does** (`adapter/ossindex/conformance.go`). For `pkg:golang`, `formatOSSIndexCoordinate` strips the trailing `%2Bincompatible` suffix before querying OSS Index while keeping canonical `%2B` intact for all other ecosystems (such as Cargo).

Reproducer against `api.guide.sonatype.com`:

```bash
# 1. Go coordinate with %2Bincompatible (or +incompatible): returns 0 advisories (description: null).
curl -s -u "guide:$SCINTX_OSSINDEX_TOKEN" -H "Content-Type: application/json" \
  https://api.guide.sonatype.com/api/v3/component-report \
  -d '{"coordinates":["pkg:golang/github.com/syncthing/syncthing@v1.6.1%2Bincompatible"]}'

# 2. Same Go release without %2Bincompatible: returns CVE-2021-21404 and CVE-2022-46165.
curl -s -u "guide:$SCINTX_OSSINDEX_TOKEN" -H "Content-Type: application/json" \
  https://api.guide.sonatype.com/api/v3/component-report \
  -d '{"coordinates":["pkg:golang/github.com/syncthing/syncthing@v1.6.1"]}'
```

Suggested fixes for Sonatype OSS Index:

1. Ignore qualifiers that do not identify the package, and the subpath, when looking up a component.
2. Match Composer versions with or without a leading `v`, as it already does for Go.
3. Strip or normalize the Go module `+incompatible` (`%2Bincompatible`) suffix when matching `pkg:golang` coordinates against Git-tag-indexed versions.

---

## 3. SCINTX deviations from the PURL specification

SCINTX itself differs from `package-url/purl-spec` in three places. All three are in `api.CanonicalPurl` (`api/purl.go`). Each one exists so that a provider can still match the package.

1. **`golang`.** `golang-definition.json` notes that the namespace and name shall be lowercased. SCINTX keeps the case, because Go module paths are case sensitive in Go and in OSV's stored records. See OSV-3. OSS Index lowercases Go paths itself, so keeping the case does no harm there.
2. **`vscode-extension`.** `vscode-extension-definition.json` says the publisher and name are not case sensitive. SCINTX keeps the case, so the OSV adapter can query the exact name first and the lowercase name second. See OSV-2.
3. **`pypi`.** `pypi-definition.json` folds `.` as well as `_` into `-`. SCINTX replaces `_` with `-` and keeps `.`, so a package such as `zope.interface` keeps its dot when it is sent to a provider.
