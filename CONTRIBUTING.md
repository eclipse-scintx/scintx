# Contributing to Eclipse SCINTX

Eclipse SCINTX (Supply Chain Intelligence Exchange) is a vendor-neutral
interchange standard and reference gateway between package registries and
supply-chain security providers. We welcome code, tests, formal models,
documentation, provider adapters, and design feedback.

Before contributing, read:

- [docs/PHILOSOPHY.md](docs/PHILOSOPHY.md) — why SCINTX exists and how it unifies the ecosystem
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — gateway components, submission lifecycle, and uploaded content
- [docs/PRINCIPLES.md](docs/PRINCIPLES.md) — design and development principles that changes are reviewed against
- [docs/CONFORMANCE.md](docs/CONFORMANCE.md) — shared specification logic vs. provider adapter conformance
- [README.md](README.md) — how to build, configure, and run the gateway
- [Eclipse SCINTX project page](https://projects.eclipse.org/projects/technology.scintx)

Follow the [Eclipse Foundation Code of Conduct](CODE_OF_CONDUCT.md) and the
[Eclipse Foundation Terms of Use](https://www.eclipse.org/legal/termsofuse.php).

## Reporting issues and proposing changes

Search [existing issues](https://github.com/eclipse-scintx/scintx/issues) first.
Use the [issue chooser](https://github.com/eclipse-scintx/scintx/issues/new/choose)
to open a general issue (bugs, enhancements, documentation, or design questions)
or a provider adapter request for a new in-tree integration. Discuss substantial
changes in an issue before implementing them. Small fixes can go straight to a
pull request.

Report suspected vulnerabilities privately through the [security policy](.github/SECURITY.md).
Keep credentials, customer data, private artifacts, and non-public security
findings out of public issues, pull requests, logs, and test fixtures.

## Eclipse contribution requirements

SCINTX follows the [Eclipse Foundation Development Process](https://www.eclipse.org/projects/dev_process/)
and distributes project material under the [Eclipse Public License 2.0](LICENSE).
Before contributing, create an [Eclipse Foundation account](https://accounts.eclipse.org/)
and sign the [Eclipse Contributor Agreement (ECA)](https://www.eclipse.org/legal/ECA.php)
unless an applicable Eclipse contributor or committer agreement already covers
you. Set Git to use your real name and the email address of your Eclipse
Foundation account so the `eclipsefdn/eca` status check passes.

Submit only material you have the right to contribute. Every Go file (`*.go`)
and shell script (`scripts/*.sh`) must carry the
`SPDX-License-Identifier: EPL-2.0` header (`./scripts/headers.sh` checks this;
exclusions live in `scripts/license-exclusions.txt`). When changing Go module
dependencies, update [DEPENDENCIES](DEPENDENCIES) and note third-party code,
assets, or dependency changes in the pull request for
[Eclipse IP due diligence](https://www.eclipse.org/legal/committer-guidelines/).

Disclose material AI assistance and name the tool in the pull request and
commit message, for example with an `Assisted-by` or `Co-authored-by` trailer.
For largely AI-generated files, follow the file disclosure and licensing
guidance in the [Eclipse Project Handbook](https://www.eclipse.org/projects/handbook/).
Review and verify the contribution yourself before requesting review.

## Development setup

Install Git, Go (see [go.mod](go.mod)), GNU Make, Bash, Python 3 with pip, and a
C compiler if you want to run the race detector. Optional checks use
`golangci-lint` (`make lint`), Java 11+ (`make formal`), Docker or Podman
(`make image-check`, `make compose-check`), and PostgreSQL
(`SCINTX_TEST_POSTGRES_URL`).

Fork the repository and create a branch from `main`:

```sh
git clone https://github.com/YOUR-GITHUB-USERNAME/scintx.git
cd scintx
git switch -c my-change
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --require-hashes -r scripts/requirements-schemas.txt
make hooks
make build
make check
```

`make check` checks formatting (`gofmt`), SPDX license headers, the generated
OpenAPI components and the JSON Schema fixtures before running `go vet`,
`golangci-lint` and `go test -race ./...`. Run `make help` to see all targets.
Keep virtual environments, local configuration and credentials out of commits.

## Updating the gateway contract

Edit shared models in `schema/*.schema.json`. Keep HTTP operations, security
and inline request and response details in `openapi/scintx.openapi.json`.
The document uses JSON syntax. The generator replaces only
`components.schemas` and preserves the surrounding text.

After changing a shared schema, run the following commands and commit
the regenerated document with the source change.

```sh
python3 scripts/generate_openapi.py
make schemas
```

For a quick read-only check, run `python3 scripts/generate_openapi.py --check`.
Both modes check local component references in request and response bodies,
including those on new routes and status codes. They also verify the models
used for submissions, reports and the shared problem response. These checks
do not compare the HTTP definitions with Go handlers.

Both `make check` and pull request CI run `scripts/check.sh`, which calls
`scripts/schemas.sh`. Stale output fails CI without rewriting the file.

## Working on the codebase

- **Principles and comments:** Follow [docs/PRINCIPLES.md](docs/PRINCIPLES.md).
  Validate input at the boundary and fail closed instead of guessing. A comment
  says *why* (a specification clause, a provider conformance ID, a security
  reason, or a trade-off) and describes the code as it is now. History belongs
  in commit messages and [CHANGELOG.md](CHANGELOG.md).
- **Specifications and provider adapters:** Implement specifications (Package
  URL ECMA-427, FIRST.org CVSS v2.0–v4.0) once in shared packages (`api/` and
  `adapter/`). Isolate provider deviations in `adapter/<provider>/conformance.go`,
  test each rule in `conformance_test.go`, and record it with a stable ID in
  [docs/CONFORMANCE.md](docs/CONFORMANCE.md).
- **Package URL type definitions:** After updating `api/testdata/purl-spec/types/`,
  run `./scripts/gen-purl-types.sh` and commit `api/purl_types_gen.go`.
- **Concurrency and content lifecycle:** When changing submission claiming,
  leases, heartbeats, attempt fencing, worker scheduling, or uploaded blob
  handling, update the TLA+ models in `formal/tla/` if the state machine
  changes and run `make formal`. CI runs it too. `FORMAL_SLOW=1 make formal`
  adds larger configurations that take minutes; run it when you change the
  worker pool.
- **Container image and health probe:** When changing `Dockerfile`,
  `.dockerignore`, startup, or `scintx health`, run `make image-check`.
- **Compose reference environment:** When changing `compose.yaml`,
  `compose.live.yaml`, `Dockerfile.fixtures`, `.dockerignore`, or the
  fixture server, run `make compose-check`.

## Submitting a pull request

- Keep each commit focused and use short, imperative Conventional Commit
  subjects.
- Test observable behavior and regression fixes. Update API types, JSON Schemas
  (`schema/`), [CHANGELOG.md](CHANGELOG.md), and documentation when public
  contracts or behavior change.
- Run `make fmt` and `make check`, plus `make formal`, `make image-check`, or
  `make compose-check` when those areas change.
- Sign off every commit (`-s`) to certify the Developer Certificate of Origin,
  and use [verified commit signing](https://docs.github.com/en/authentication/managing-commit-signature-verification/signing-commits)
  (`-S`) for commits targeting `main`:

```sh
git add <changed-files>
git commit -s -S -m "fix(adapter): handle empty responses"
git push -u origin my-change
```

Keep pull requests small. Describe the change and the reason for it. Changes
are reviewed against the principles in [docs/PRINCIPLES.md](docs/PRINCIPLES.md). Link the
related issue in the pull request description. Do not report security
vulnerabilities through pull requests. See the [security policy](.github/SECURITY.md).
