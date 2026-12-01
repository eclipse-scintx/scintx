# Official Package URL data

This directory holds data copied from
<https://github.com/package-url/purl-spec>. License: MIT. Copyright (c) the
purl authors.

## `types/`: the type definitions

`types/<type>-definition.json` are the files of `types/` in purl-spec,
byte for byte. `types/COMMIT` names the commit they came from.

`internal/tools/purlgen` compiles them into Go code: `api/purl_types_gen.go`.
The parser reads its per-type rules from that code.

| Task | Command |
|---|---|
| Regenerate the Go code from the stored files (no network) | `./scripts/gen-purl-types.sh` |
| Ask GitHub whether the definitions changed | `./scripts/gen-purl-types.sh --check` |
| Download the latest definitions and regenerate | `./scripts/gen-purl-types.sh --update` |
| Same, from a branch, tag, or commit | `./scripts/gen-purl-types.sh --update <ref>` |

Three tests in `internal/tools/purlgen` guard this:

- `TestGeneratedFileIsCurrent`: the Go file is exactly what the generator
  writes for the stored files.
- `TestNoDataIsLost`: each Go value, written back as JSON, equals its source
  file.
- `TestUpstreamDefinitionsUnchanged`: the stored files equal the files on
  GitHub. It only runs with `SCINTX_PURL_SPEC_ONLINE=1` (`--check` sets it).

The generator decodes the files strictly. If upstream adds a field that the
Go types in `api/purl_typedef.go` do not have, it stops with an error. Add
the field there, then run it again.

## `vectors.json`: the test vectors

`vectors.json` holds the official test vectors.
`api/purl_spec_conformance_test.go` runs all of them.

- Source files: `tests/spec/specification-test.json` and every
  `tests/types/*-test.json`, at commit `224e05d` (2026-11-25).
- The test content is unchanged. The files were only joined into one list:
  - The `tests` arrays of all files are in one JSON array, one vector per line.
  - Each vector has a `file` field that names the file it came from.
  - The `expected_message` field was dropped. The test does not read it.

Five vectors are not checked, because the vector itself is wrong. Each one
contradicts the specification text, its own type definition, or another
official vector for the same input. They are listed in `upstreamVectorErrors`
in `api/purl_spec_upstream_errors_test.go`. The test fails when an entry there
matches no vector, so the list cannot go stale.

| Vector | Why it cannot pass |
|---|---|
| `gem` and `rpm` parse vectors with an uppercase qualifier key (`?Platform=java`, `?Arch=i386`) | They expect an error. The validate vector for the same input expects the key to be lowercased, and so does "How to parse a PURL". SCINTX lowercases the key. |
| `git` validate vector `pkg:git/github/Package-url/purl-Spec@...` | It expects lowercase. `git-definition.json` marks namespace and name as case sensitive. SCINTX keeps the case. |
| `pypi` parse and build vectors for `My.PyPI_.--._Package` | A data entry mistake: a message text was put in the `subpath` field. The validate vector for the same input is correct and passes. |

To update the vectors: download the files listed above from a newer commit,
join them the same way, replace `vectors.json`, and run
`go test ./api -run TestPurlSpecOfficialVectors`.
