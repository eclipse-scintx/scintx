# Specification Conformance

Eclipse SCINTX follows a strict architectural principle for specification conformance:

1. **Specification logic is shared.** Industry specifications—such as Package URL ([`package-url/purl-spec`](https://github.com/package-url/purl-spec)), FIRST.org CVSS v2.0 / v3.0 / v3.1 / v4.0, and the OpenSSF OSV schema—are implemented once in shared canonical packages (`api/` and `adapter/`).
2. **Adapter conformance logic is explicitly delineated.** Upstream providers frequently deviate from industry specifications in the inputs they accept or the responses they return. Rather than mixing provider quirks into shared packages or scattering workarounds across HTTP client code, each adapter isolates provider-specific logic in a dedicated conformance layer (`adapter/<provider>/conformance.go` and response normalizers) whose sole job is to **conform the adapter to the shared specification**.

**What this document covers.** The Package URL rules have numbered entries per provider (`OSV-1`, `OSSI-1`, and so on). CVSS scoring is described in [CVSS Conformance of SCINTX](#cvss-conformance-of-scintx), the severity rules per provider have their own numbered entries (`OSV-S1`, `OSSI-S1`, and so on), and [Adapter coverage and gaps](#4-adapter-coverage-and-gaps) records what each adapter covers across capabilities, ecosystems, identifier forms, and severity mapping. SCINTX reads OSV-schema records from OSV.dev. It does not claim to implement the whole OSV schema.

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
| **Package URL (`purl-spec`, ECMA-427)** | `api/purl.go`, `api/purl_parse.go`, `api/purl_norm.go`, `api/purl_typedef.go`, `api/purl_types_gen.go` (generated), `api/purl_types.go`, `api/purl_type_rules.go`, `api/purl_build.go`, `adapter/purl.go`, `adapter/purl_qualifiers.go`, `adapter/ecosystems.go` (validated by the official test vectors in `api/purl_spec_conformance_test.go`) | `adapter/osv/conformance.go`, `adapter/osv/conformance_vscode.go`, `adapter/ossindex/conformance.go` (validated by `conformance_test.go` and `conformance_vscode_test.go`) |
| **CVSS v2.0 / v3.0 / v3.1 / v4.0 & Severity** | `adapter/severity.go`, `adapter/cvss_vector.go`, `adapter/cvss_v2.go`, `adapter/cvss_v3.go`, `adapter/cvss_v4.go`, `adapter/cvss_v4_table.go` (validated by `adapter/cvss_test.go` and `adapter/cvss_v4_test.go`) | `adapter/osv/severity.go`, `adapter/ossindex/normalize.go` (maps provider-specific fields, vector-only entries, and multi-package advisories to the shared scale) |
| **Advisory & Report Provenance** | `adapter/report.go`, `adapter.MatchesPackageCoordinate` in `adapter/purl.go` | `adapter/osv/normalize.go`, `adapter/ossindex/normalize.go`, `adapter/ossindex/client.go` (filters withdrawn advisories, verifies coordinate alignment, and preserves provenance) |

Two rules hold across every conformance boundary:

- **SCINTX never guesses.** When an adapter cannot conform a provider's input or output to the specification safely, it fails closed. That adapter's report is marked `errored` with the reason. The submission ends as `partial` if another provider answered, and as `failed` if none did.
- **Every adaptation is recorded.** Each report's `responseMetadata` records the exact query or coordinate adaptation sent to the provider.

---

## CVSS Conformance of SCINTX

SCINTX scores CVSS vector strings with the equations of the FIRST.org specifications: CVSS v2.0, v3.0, v3.1, and v4.0. The code is in `adapter/cvss_v2.go`, `adapter/cvss_v3.go`, and `adapter/cvss_v4.go`.

**Which score rates a vector.** A vector can carry more than its Base metrics. SCINTX rates a vector by the most refined score it defines, in every version alike:

| Version | Vector has only Base metrics | Vector also has Temporal or Threat metrics | Vector also has Environmental metrics |
|---|---|---|---|
| v2.0, v3.0, v3.1 | Base score | Temporal score | Environmental score |
| v4.0 | CVSS-B | CVSS-BT | CVSS-BE or CVSS-BTE |

A metric set to Not Defined (`X`, or `ND` in v2.0) counts as left out. The v4.0 Supplemental metrics do not change the score.

**From score to severity.** The score maps to the qualitative ratings of CVSS v3.x and v4.0:

| Score | Severity |
|---|---|
| 9.0 to 10.0 | `critical` |
| 7.0 to 8.9 | `high` |
| 4.0 to 6.9 | `medium` |
| 0.1 to 3.9 | `low` |
| 0.0 | `info` (CVSS calls it None) |

CVSS v2.0 defines no qualitative ratings. SCINTX rates a v2.0 score on the same scale, so all versions read alike.

**Vectors are read strictly.** One reader (`adapter/cvss_vector.go`) checks every vector against the vector string rules of its version. A vector that breaks them has no defined score, so it gives no severity. SCINTX does not guess one. The reader refuses:

- a missing or unknown version prefix. Only CVSS v2.0 may have none, because its specification defines no prefix. `CVSS:2.0/` is also read.
- a missing Base metric.
- a metric that appears twice.
- an unknown metric or value. Names and values are case sensitive.
- metrics out of order, in v2.0 and v4.0. Their specifications fix the order. CVSS v3.x accepts any order.

A score given as a number must be a plain decimal from 0 to 10. `NaN`, `Inf`, and exponent or hexadecimal spellings are refused.

**How this is proven.** `adapter/cvss_test.go` and `adapter/cvss_v4_test.go` check the worked examples of the specifications, the rules above, and each refused form. On 2026-11-28 the equations were also compared with the 878,034 reference vectors of Red Hat's [`cvss`](https://github.com/RedHatProductSecurity/cvss) library: the Base, Temporal, and Environmental scores for v2.0, v3.0, and v3.1, and the score for v4.0. Every score matched. Those vectors are under the LGPL, so they are not stored in this repository. `adapter/testdata/cvss_v4_reference.txt` holds our own random v4.0 vectors, at least one for each of the 270 MacroVectors, with the scores that library computes for them.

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
| It ignores a qualifier and answers anyway, for the public package of the same name. | The adapter refuses the PURL, unless the qualifier only picks a file or build, or names the default registry. This rule is shared by all adapters (`adapter.CheckQualifiers`). |
| It compares names in a different letter case than the specification says. | The canonical PURL follows the specification. The adapter also tries the spelling the client submitted where the provider needs it. |
| It compares the version as plain text. A prefix or suffix changes the match. | SCINTX sends the version as submitted, in canonical percent-encoding. A name-based query, which is not a PURL, gets the plain decoded text. Send the version as the registry lists it. |

## Contents

- [1. OSV.dev](#1-osvdev)
- [2. Sonatype OSS Index](#2-sonatype-oss-index)
- [3. Severity by provider](#3-severity-by-provider)
- [4. Known limits](#4-known-limits)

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
| **OSV-6** | Qualifiers such as `repository_url` | Qualifiers OSV does not know are ignored without notice. A PURL for a private registry gets the findings of the public package. |
| **OSV-7** | `pkg:deb/debian` with `?distro=debian-<n>` | Only a codename (`bullseye`) or a bare number (`11`) is understood. `debian-11` matches nothing. |

### OSV-1: `pkg:vscode-extension` has no `package.purl`

- **What the specification says.** A VS Code extension is `pkg:vscode-extension/<publisher>/<name>@<version>`. The registry is given by the optional `repository_url` qualifier.
- **What OSV does.** Advisories in the `VSCode` and `VSCode:<registry-url>` ecosystems have no `package.purl`. The extension is stored as `<publisher>.<name>` in `package.name`. A PURL query for a VS Code extension therefore matches no record.
- **What SCINTX does** (`adapter/osv/conformance_vscode.go`). Because OSV does not populate `package.purl` on `VSCode` advisories, SCINTX converts the PURL directly into OSV's `{ecosystem, name, version}` query format instead of sending a `package.purl` request that would always return `{}`. It joins publisher and name with a dot, maps `repository_url` to `VSCode:<url>` (defaulting to `VSCode` for the Visual Studio Marketplace), and records every converted query under `fallbackQueries` in `responseMetadata`.

### OSV-2: `pkg:vscode-extension` names are matched case-sensitively

- **What the specification says.** The publisher and the name are not case sensitive.
- **What OSV does.** It compares `package.name` exactly. It stores some names in mixed case (`CodeInKlingon.git-worktree-menu`) and others in lowercase (`ms-python.python`).
- **What SCINTX does** (`adapter/osv/conformance_vscode.go`). The canonical PURL is lowercase, as the specification says. The adapter reads the spelling the client submitted (`artifact.submittedPurl`), queries that exact name first, and then queries the lowercase name.- **Limit.** If the caller sends a lowercase PURL for an extension that OSV stores in mixed case, no query can match that record. The original case cannot be recovered from the PURL. Callers should send the publisher and name exactly as the registry shows them.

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

- **What the specification says.** `types/golang-definition.json` marks the namespace and name as case sensitive (`case_sensitive: true`). SCINTX applies that machine-readable field, as it does for every other type. A free-text note in the same file says they "shall be lowercased". No official test vector asks for lowercasing. Go module paths themselves are case sensitive.
- **What OSV does.** The PURL lookup lowercases the module path. The stored `Go` records keep the original case (`github.com/Masterminds/vcs`). A PURL query for a module with uppercase letters therefore matches no record. The stored versions also have no leading `v`.
- **What SCINTX does** (`api/purl_types.go`, `adapter/osv/conformance.go`). It keeps the case of Go module paths, as the type definition says. When the PURL query finds nothing and the path has uppercase letters, it queries `ecosystem: "Go"` with the exact path and the version without its leading `v`.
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
2. **`package-url/purl-spec`:** Remove the note that contradicts `case_sensitive: true`, namely that Go namespaces and names shall be lowercased. Go module paths are case sensitive in the Go toolchain. `go.mod` and `proxy.golang.org` escape uppercase letters with `!` instead of folding case.

### OSV-4: `pkg:apk/alpine` does not use the `distro` qualifier

- **What the specification says.** An Alpine package names its release with the `distro` qualifier, for example `pkg:apk/alpine/openssl@1.1.1k-r0?distro=v3.14`.
- **What OSV does.** Its Alpine records store `pkg:apk/alpine/<name>?arch=source` with no `distro` qualifier. The release is stored only in `package.ecosystem` (`Alpine:v3.14`). A PURL query for an Alpine package matches no record, with or without the qualifier.
- **What SCINTX does** (`adapter/osv/conformance.go`). When `distro` is present, it queries `ecosystem: "Alpine:vX.Y"` by name. A patch number is left out (`alpine-3.14.2` becomes `v3.14`), because OSV has one ecosystem per release branch. Checked on 2026-12-29: `openssl` `1.1.1k-r0` returns 10 advisories for `Alpine:v3.14` and none for `Alpine:v3.14.2` or `Alpine:edge`. When `distro` is missing or names no release (`edge`, `3`), it rejects the PURL with `unsupported_artifact_input`, because OSV would find nothing.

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

### OSV-6: unknown qualifiers are ignored without notice

- **What the specification says.** Qualifiers are part of what a PURL identifies. `repository_url` names a registry other than the default one.
- **What OSV does.** It drops qualifiers it does not know and answers for the rest of the PURL. `pkg:npm/lodash@4.17.20?repository_url=https://npm.internal.example` returns the advisories of the public `lodash`. A private package with the same name is a different package.
- **What SCINTX does** (`adapter/purl_qualifiers.go`, `adapter/osv/conformance.go`). The shared `adapter.CheckQualifiers` rule lets three kinds of qualifier through: one that only picks a file or build of the same release (`type`, `classifier`, `arch`, ...), a `repository_url` that names the default registry of the type, and one the provider really uses (for OSV: `distro` and `epoch` on `deb`, `apk`, and `rpm`, and `repository_url` on `vscode-extension`, see OSV-1). Any other qualifier is refused with `unsupported_artifact_input`. The OSS Index adapter uses the same rule (OSSI-1).

```bash
# Returns the advisories of the public lodash package, although the PURL names another registry.
curl -s https://api.osv.dev/v1/query \
  -d '{"package":{"purl":"pkg:npm/lodash@4.17.20?repository_url=https://npm.internal.example"}}'
```

Suggested fix for OSV.dev: Return no match, or an error, when a PURL carries a `repository_url` that OSV does not index.

### OSV-7: `distro=debian-<n>` matches nothing

- **What the specification says.** `deb-definition.json` leaves the `distro` value open. Many tools write `distro=debian-11`.
- **What OSV does.** Checked on 2026-11-28 with `pkg:deb/debian/curl@7.74.0-1.3`: `?distro=bullseye` and `?distro=11` return 8 advisories. `?distro=debian-11` returns none, so a vulnerable package looks clean.
- **What SCINTX does** (`adapter/osv/conformance.go`). It rewrites `debian-<n>` to `<n>` in the PURL it sends. Every other value is sent unchanged. The PURL that was sent is recorded as `queryPurl` in the report's `responseMetadata`.

```bash
# 1. Bare release number: returns 8 advisories.
curl -s https://api.osv.dev/v1/query -d '{"package":{"purl":"pkg:deb/debian/curl@7.74.0-1.3?distro=11"}}'

# 2. Same release as "debian-11": no record matches.
curl -s https://api.osv.dev/v1/query -d '{"package":{"purl":"pkg:deb/debian/curl@7.74.0-1.3?distro=debian-11"}}'
```

Suggested fix for OSV.dev: Accept `debian-<n>` as a name for the release, or answer with an error for a `distro` value it does not know.

---

## 2. Sonatype OSS Index

Endpoint: `POST /api/v3/component-report` on `https://api.guide.sonatype.com`. Adapter: `adapter/ossindex`.

| ID | PURL type or feature | Where OSS Index does not conform |
| :--- | :--- | :--- |
| **OSSI-1** | Qualifiers and subpath | A coordinate that carries `?qualifiers` or `#subpath` does not match its component. |
| **OSSI-2** | `pkg:composer` versions | A version matches only in the exact form Packagist lists it, with or without a leading `v`. |
| **OSSI-3** | `pkg:golang` `+incompatible` versions | Go module versions carrying `+incompatible` (`%2Bincompatible`) do not match because OSS Index indexes Go versions by their raw Git tag without `+incompatible`. |
| **OSSI-4** | `pkg:pypi` names with a dot | The canonical name folds `.` into `-` (`ruamel-yaml`). OSS Index folds case, `-`, and `_`, but not `.`, so the canonical name does not match. |

The entries below were checked against the live Sonatype Guide API on 2026-11-28. The legacy endpoint (`https://ossindex.sonatype.org`) was not checked and may behave differently.

### OSSI-1: qualifiers and subpath are not ignored

- **What the specification says.** Qualifiers and the subpath are optional parts of a PURL. A service that accepts PURLs should accept them. Some qualifiers only add detail (`type=jar`). Others help identify the package: `repository_url` names a non-default registry (see OSV-1), and `distro` names a release (see OSV-4).
- **What OSS Index does.** A coordinate that carries any qualifier or a subpath matches nothing. `pkg:maven/org.apache.commons/commons-text@1.9` returns CVE-2022-42889. The same coordinate with `?type=jar`, with `?repository_url=https://repo.maven.apache.org/maven2`, or with `#sub` returns no vulnerabilities.
- **What SCINTX does** (`adapter/purl_qualifiers.go`, `adapter/ossindex/conformance.go`). It looks at each qualifier before it removes any. The rule is the shared `adapter.CheckQualifiers` (see OSV-6). OSS Index uses no qualifier at all, so:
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
- **What SCINTX does** (`adapter/ossindex/conformance.go`, `formatOSSIndexCoordinate`). It sends the version exactly as submitted. Removing the leading `v` would make `laravel/framework@v8.0.0` look clean.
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

### OSSI-4: `pkg:pypi` names with a dot do not match in canonical form

- **What the specification says.** `pypi-definition.json`: the name is lowercase, and every run of `-`, `_`, or `.` becomes one `-`. The canonical name of `ruamel.yaml` is `ruamel-yaml`.
- **What OSS Index does.** It lowercases the name and folds `_` into `-`. It does not fold `.`. `pkg:pypi/ruamel.yaml@0.16.0` and `pkg:pypi/Ruamel.Yaml@0.16.0` return one advisory. `pkg:pypi/ruamel-yaml@0.16.0` and `pkg:pypi/ruamel_yaml@0.16.0` return none.
- **What SCINTX does** (`adapter/ossindex/conformance.go`, `pypiRegistryName`). The dots cannot be recovered from the canonical name. The adapter takes the name from the spelling the client submitted (`artifact.submittedPurl`), lowercases it, and folds `-` and `_` as OSS Index does. The dots stay. The coordinate that was sent is recorded as `queriedCoordinate`.
- **Limit.** If the caller sends the dash form (`ruamel-yaml`) for a package that PyPI lists with a dot, OSS Index matches nothing. Callers should send the name as PyPI lists it.

Reproducer against `api.guide.sonatype.com`:

```bash
# 1. Name with its dot: returns 1 advisory.
curl -s -u "guide:$SCINTX_OSSINDEX_TOKEN" -H "Content-Type: application/json" \
  https://api.guide.sonatype.com/api/v3/component-report \
  -d '{"coordinates":["pkg:pypi/ruamel.yaml@0.16.0"]}'

# 2. Canonical PURL name: the report lists no vulnerabilities.
curl -s -u "guide:$SCINTX_OSSINDEX_TOKEN" -H "Content-Type: application/json" \
  https://api.guide.sonatype.com/api/v3/component-report \
  -d '{"coordinates":["pkg:pypi/ruamel-yaml@0.16.0"]}'
```

Suggested fixes for Sonatype OSS Index:

1. Ignore qualifiers that do not identify the package, and the subpath, when looking up a component.
2. Match Composer versions with or without a leading `v`, as it already does for Go.
3. Strip or normalize the Go module `+incompatible` (`%2Bincompatible`) suffix when matching `pkg:golang` coordinates against Git-tag-indexed versions.
4. Fold `.` in PyPI names the same way as `-` and `_`, as the PyPI name normalization rule says.

---

## 3. Severity by provider

Every finding has one severity. The CVSS scoring behind it is shared (see [CVSS Conformance of SCINTX](#cvss-conformance-of-scintx)). The entries below say how each provider's severity data becomes that one value. All ratings of a record stay in the finding's `metadata`, so a client can apply its own rule.

The entries were checked against the live APIs on 2026-11-28: about 17,000 OSV records from 26 ecosystems, and 1,006 OSS Index entries from 40 packages.

| ID | Provider data | What SCINTX does |
| :--- | :--- | :--- |
| **OSV-S1** | One record carries several ratings that disagree. | The provider's own label wins. Without a label, the newest CVSS version wins. |
| **OSV-S2** | Malware records (`MAL-`) carry no severity. | They are `critical`. |
| **OSV-S3** | A record for several packages can rate each package differently. | Only the ratings of the queried package count. |
| **OSV-S4** | Distributions use their own words, and some words are not ratings. | Rating words are mapped. Other words are skipped. |
| **OSSI-S1** | `cvssScore` and `cvssVector` of one entry can disagree. | The score rates the entry. |
| **OSSI-S2** | Some CVSS v3 vectors have no `CVSS:3.x/` prefix. | The vector is refused. The score rates the entry. |

OSV-S1 to OSV-S4 are not deviations from a specification. They are the rules SCINTX uses to pick one value from OSV data. OSSI-S1 and OSSI-S2 are places where OSS Index data does not follow CVSS.

### OSV-S1: one record, several ratings

- **Why ratings disagree.** There are two causes.
  - *Two CVSS versions.* An advisory can have a CVSS v3 and a CVSS v4.0 vector. CVSS v4.0 is not a conversion of v3. The two are scored separately, often by different people at different times.
  - *CVSS next to a distribution label.* The CVSS vector rates the bug in general. Ubuntu's priority and Debian's urgency rate the bug as that distribution builds and ships the package.
- **What OSV returns.** `GHSA-vfww-5hm6-hx2j` has the label `LOW`, a v3.1 vector that scores 9.6, and a v4.0 vector that scores 2.1. `UBUNTU-CVE-2024-4741` has a v3.1 vector that scores 9.8 and the Ubuntu priority `low`.
- **What SCINTX does** (`adapter/osv/severity.go`).
  1. The provider's own label wins when the record has one. It is read from `database_specific.severity` (GitHub, Bitnami), from `ecosystem_specific` or `database_specific` of the affected package (Debian `urgency`, Android `severity`), and from a severity entry that is a word (type `Ubuntu`). When several labels apply, the highest wins.
  2. Without a label, the vector of the newest CVSS version wins: v4.0, then v3.1, v3.0, v2.0. For two vectors of the same version, the higher rating wins. A vector that the strict reader refuses is skipped.
  3. A record with neither is `unknown`.
- **Other tools.** Trivy and Grype also take the severity of the data source before CVSS. OSV-Scanner reports the highest CVSS score.

```bash
# 1. database_specific.severity is LOW. severity holds a v3.1 vector (9.6) and a v4.0 vector (2.1).
#    SCINTX reports low.
curl -s https://api.osv.dev/v1/vulns/GHSA-vfww-5hm6-hx2j

# 2. severity holds a v3.1 vector (9.8) and the entry {"type": "Ubuntu", "score": "low"}.
#    SCINTX reports low.
curl -s https://api.osv.dev/v1/vulns/UBUNTU-CVE-2024-4741
```

### OSV-S2: malware records carry no severity

- **What OSV returns.** A `MAL-` record describes a malicious package. It has no `severity` entry and no label.
- **What SCINTX does.** It reports `critical`. A malicious package must not be used at all.

```bash
# The record has no "severity" field.
curl -s https://api.osv.dev/v1/vulns/MAL-2025-191158
```

### OSV-S3: a record for several packages

- **What the OSV schema says.** `severity` can be set on the record or on each `affected[]` entry, so one record can rate each package differently.
- **What SCINTX does.** It reads only the `affected[]` entries whose package matches the queried PURL (`adapter.MatchesPackageCoordinate`). When no entry matches, it reads all of them.
- **Test.** `TestSeverityPackagePrecedenceAndSourcePreservation` in `adapter/osv/provenance_test.go`.

### OSV-S4: distribution words

- **What OSV returns.** Debian records carry `ecosystem_specific.urgency`. Ubuntu records carry a severity entry of type `Ubuntu`. Some values are not ratings.
- **What SCINTX does.** It maps the words below. The match ignores letter case.

| Word | Severity |
|---|---|
| `critical` | `critical` |
| `high` | `high` |
| `medium`, `moderate` | `medium` |
| `low` | `low` |
| `unimportant`, `negligible`, `none`, `info`, `informational` | `info` |
| `not yet assigned`, `end-of-life`, and any other word | Skipped. The CVSS vectors rate the record. |

```bash
# 1. urgency is "unimportant", next to a v3.1 vector that scores 7.5. SCINTX reports info.
curl -s https://api.osv.dev/v1/vulns/DEBIAN-CVE-2005-2946

# 2. urgency is "not yet assigned", which is no rating. The v3.0 vector (7.5) rates the record: high.
curl -s https://api.osv.dev/v1/vulns/DEBIAN-CVE-2000-1254
```

### OSSI-S1: score and vector disagree

- **What OSS Index returns.** Every entry has a `cvssScore` and a `cvssVector`. In 2 of 1,006 entries the two give different ratings:
  - `CVE-2026-7666` on `pkg:pypi/django@2.0` has the score 2.3. Its v4.0 vector has no impact at all, which scores 0.0.
  - `CVE-2026-45067` on `pkg:composer/symfony/symfony@v4.0.0` has the score 7.2 (high). Its v4.0 vector scores 6.9 (medium).
- **What SCINTX does** (`adapter/ossindex/normalize.go`). The score rates the entry. It is the rating OSS Index itself shows. The vector is read only when an entry has no score. Both are kept in the finding's `metadata`.

```bash
# Compare cvssScore and cvssVector of CVE-2026-7666 in the answer.
curl -s -u "guide:$SCINTX_OSSINDEX_TOKEN" -H "Content-Type: application/json" \
  https://api.guide.sonatype.com/api/v3/component-report \
  -d '{"coordinates":["pkg:pypi/django@2.0"]}'
```

### OSSI-S2: CVSS v3 vectors without a prefix

- **What the specification says.** A CVSS v3 vector string starts with `CVSS:3.0/` or `CVSS:3.1/`. Only CVSS v2.0 vectors have no prefix.
- **What OSS Index returns.** `CVE-2026-70609` on `pkg:npm/electron@10.0.0` has the vector `AV:N/AC:H/PR:H/UI:R/S:U/C:H/I:H/A:N`. Its metrics are those of CVSS v3, but the prefix is missing. OSS Index also returns CVSS v2.0 vectors, which are valid without a prefix (`CVE-2015-1831`: `AV:N/AC:L/Au:N/C:P/I:P/A:P`).
- **What SCINTX does.** The strict reader refuses the vector. SCINTX does not guess its version. The entry's score rates it, as in OSSI-S1.

```bash
# Look at cvssVector of CVE-2026-70609 in the answer.
curl -s -u "guide:$SCINTX_OSSINDEX_TOKEN" -H "Content-Type: application/json" \
  https://api.guide.sonatype.com/api/v3/component-report \
  -d '{"coordinates":["pkg:npm/electron@10.0.0"]}'
```

---

## 4. Adapter coverage and gaps

This section records what the OSV (`osv`) and Sonatype OSS Index (`ossindex`) adapters cover in the reference environment and where gaps remain (#48).

### 4.1 Capabilities and checks

| Capability | SCINTX checks | OSV (`osv`) | OSS Index (`ossindex`) | Gap |
| :--- | :--- | :--- | :--- | :--- |
| `vulnerabilities` | `known-vulnerabilities` | Covered | Covered | Neither adapter evaluates `exploitability` or `reachability`. |
| `threats` | `malware` | Covered (`MAL-*` advisories) | Not supported | Neither adapter evaluates `typosquatting`, `install-scripts`, or `obfuscation`. On ecosystems covered only by OSS Index (`cocoapods`, `conda`), `malware` is not evaluated, so the `known-malware` rule in `baseline-security` remains in `unresolvedRules`. |
| `health` | `maintainer-activity`, `scorecard`, `abandonment` | Not supported | Not supported | No registered adapter in Milestone 2 covers `health`. |
| `licenses` | `license-detection`, `license-compatibility` | Not supported | Not supported | No registered adapter in Milestone 2 covers `licenses`. |
| `integrity` | `signature-verification`, `slsa-provenance`, `checksum-match` | Not supported | Not supported | No registered adapter in Milestone 2 covers `integrity`. |
| `dependencies` | `dependency-graph`, `sbom-extraction` | Not supported | Not supported | No registered adapter in Milestone 2 covers `dependencies`. |

`baseline-security` declares only `vulnerabilities` and `threats`. A custom policy that declares one of the capabilities without a provider gets `partial` evidence.

### 4.2 Ecosystems (`purl-spec` types)

SCINTX validates all 43 registered [`package-url/purl-spec`](https://github.com/package-url/purl-spec) types plus 5 distribution shorthand aliases (`alpine`, `debian`, `ubuntu`, `rocky`, `almalinux`).

| Coverage | PURL types |
| :--- | :--- |
| **Both `osv` and `ossindex` (12 canonical types)** | `cargo`, `composer`, `conan`, `cran`, `gem`, `golang`, `maven`, `npm`, `nuget`, `pypi`, `rpm` (plus `rocky` and `almalinux` aliases on OSV), `swift` |
| **`osv` only (7 canonical types + 3 distro aliases)** | `apk` (`alpine`), `bioconductor`, `deb` (`debian`, `ubuntu`), `hackage`, `hex`, `pub`, `vscode-extension` |
| **`ossindex` only (2 canonical types)** | `cocoapods`, `conda` |
| **Neither adapter (22 canonical types — fail closed with `unsupported_artifact`)** | `alpm`, `bazel`, `bitbucket`, `bitnami`, `brew`, `chrome-extension`, `cpan`, `docker`, `generic`, `git`, `github`, `huggingface`, `julia`, `luarocks`, `mlflow`, `oci`, `opam`, `otp`, `qpkg`, `swid`, `vcpkg`, `yocto` |

### 4.3 Artifact inputs and identifier forms

| Area | OSV (`osv`) | OSS Index (`ossindex`) | Gaps |
| :--- | :--- | :--- | :--- |
| **Artifact input type** | `purl` with an exact version (`adapter.ExtractAndValidatePURL`). | `purl` with an exact version (`adapter.ExtractAndValidatePURL`). | Unversioned PURLs, version ranges (`>=`, `*`, `1.x`, `[,1.0)`), names that move between releases (such as `latest`, `RELEASE` and `master`), `digest` inputs, and `content` uploads are rejected (`unsupported_artifact_input`). |
| **PURL qualifiers & subpath** | Refuses artifact-selecting qualifiers via `adapter.CheckQualifiers` (`OSV-6`). Translates `vscode-extension` (`repository_url`), mixed-case `golang`, Alpine `apk` (`distro`, `epoch`), and `distro=debian-<n>` (`OSV-1`..`OSV-7`). | Refuses artifact-selecting qualifiers via `adapter.CheckQualifiers` and strips accepted non-selecting qualifiers (`type`, `classifier`, `arch`) and subpaths before querying (`OSSI-1`). Adapts `composer`, `+incompatible` `golang`, and dotted `pypi` names (`OSSI-2`..`OSSI-4`). | Non-OpenVSX `repository_url` values, `checksum`, `vcs_url`, `download_url`, and `file_name` qualifiers fail closed on both adapters. |
| **Finding primary ID (`finding.id`)** | OSV advisory ID (`GHSA-*`, `MAL-*`, `CVE-*`, `GO-*`, `PYSEC-*`, `RUSTSEC-*`, `DSA-*`, `UBUNTU-CVE-*`, `ALSA-*`, `RLSA-*`). | OSS Index vulnerability ID (`CVE-*` or `sonatype-*`). | The two adapters often report the same vulnerability under different primary `finding.id` values (for example `GHSA-35jh-r3h4-6jhm` from OSV and `CVE-2021-23337` from OSS Index) while sharing the CVE in `finding.identifiers`. |
| **Cross-reference identifiers (`finding.identifiers` & `finding.metadata`)** | `finding.identifiers` holds deduplicated `[id, aliases..., upstream...]`. `finding.metadata` keeps `aliases`, `related`, and `upstream`. CWEs appear only inside `finding.metadata.databaseSpecific.cwe_ids` when the upstream feed provides them (such as GHSA). | `finding.identifiers` holds deduplicated `[id, cve, displayName]` (prose `displayName` strings containing whitespace are excluded). `finding.metadata` keeps `cve` and a single `cwe` string. | OSS Index does not emit `GHSA-*`, `PYSEC-*`, `RUSTSEC-*`, or `GO-*` aliases and carries at most one CWE string per finding. OSV does not have a top-level CWE field outside `database_specific`. |

### 4.4 Severity mapping and gaps

| Aspect | OSV (`osv`) | OSS Index (`ossindex`) | Gaps |
| :--- | :--- | :--- | :--- |
| **Primary rating source** | Provider label (`database_specific.severity`, `ecosystem_specific.urgency`, or `Ubuntu` priority) before CVSS (`OSV-S1`, `OSV-S4`). `MAL-*` advisories are always `critical` (`OSV-S2`). | Numeric `cvssScore` (`0.0`–`10.0`) mapped via `adapter.SeverityFromCVSSFloat` (`OSSI-S1`). | A distribution urgency label on OSV (`low` or `unimportant`) overrides a higher general CVSS vector by design (`OSV-S1`). |
| **CVSS vector fallback** | Used when no provider label is present; newest CVSS version wins (`v4.0` > `v3.1` > `v3.0` > `v2.0`), scoped to the queried package (`OSV-S1`, `OSV-S3`). | Used only when `cvssScore` is omitted (`OSSI-S1`). Prefixless CVSS v3 vectors are refused by the strict parser (`OSSI-S2`). | OSV records that carry neither a label nor a CVSS vector (common in `GO-*`, `PYSEC-*`, and `ALSA-*` advisories) map to `unknown` (`OSV-S1`), which does not trigger `high` or `critical` severity rules unless paired with a rated record such as a `GHSA-*` advisory. |

---

## 5. Known limits

The points below are open. None of them is a deviation of SCINTX from the specification. They are limits of a provider that SCINTX does not work around.

- **OSV reports for every release on Ubuntu and RPM distributions.** OSV does not read `distro` or `epoch` on `pkg:deb/ubuntu` and `pkg:rpm/...`. Checked on 2026-11-28: `pkg:rpm/almalinux/bind@9.11.36-3.el8` returns the same 41 advisories with `?distro=almalinux-8`, `?epoch=32`, `?epoch=99`, or no qualifier. A query by ecosystem `AlmaLinux:8` and version `32:9.11.36-3.el8` returns 16. SCINTX sends the PURL as is. The answer lists more findings than apply to the one release, and it misses none: every advisory of the per-release query is in the PURL answer. This holds for AlmaLinux (16 of 41), Ubuntu (`Ubuntu:20.04:LTS`, 59 of 96 for `curl@7.68.0-1ubuntu2`), and Debian (8 of 144). A precise answer needs a query by release ecosystem, as for Alpine (OSV-4). SCINTX does not send that query.
- **A Debian PURL without `distro` gets the findings of all Debian releases.** `pkg:deb/debian/curl@7.74.0-1.3` returns 144 advisories, and 8 with `?distro=bullseye`. Send `distro` for a precise answer.
- **A `distro` value OSV does not know matches nothing.** `?distro=nonsense` on a Debian PURL returns no advisories and no error. SCINTX cannot tell a wrong value from a clean package. Only the `debian-<n>` form is rewritten (OSV-7).
- **Many OSV records carry no severity at all.** They are reported as `unknown`. Examples are records of the Go vulnerability database (`GO-2022-0390`), PyPA (`PYSEC-2007-1`), and AlmaLinux (`ALSA-2022:6224`). The same bug often also has a GitHub record with a rating, and both are returned.
- **OSS Index compares npm, NuGet, and conda names case sensitively.** `pkg:npm/lodash@4.17.20` returns 5 advisories and `pkg:npm/Lodash@4.17.20` none. `pkg:nuget/Newtonsoft.Json@12.0.1` returns 1 and `pkg:nuget/newtonsoft.json@12.0.1` none. The specification keeps the case of these names, so SCINTX sends them as submitted. Send the name as the registry lists it.
