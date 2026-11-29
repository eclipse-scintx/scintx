# Official Package URL test vectors

`vectors.json` holds the official Package URL (PURL) test vectors.
`api/purl_spec_conformance_test.go` runs all of them.

## Source

- Repository: <https://github.com/package-url/purl-spec>
- Commit: `224e05d` (2026-11-25)
- Files: `tests/spec/specification-test.json` and every `tests/types/*-test.json`
- License: MIT. Copyright (c) the purl authors.

## What was changed

Nothing in the test content. The files were only joined into one list:

- The `tests` arrays of all files are in one JSON array, one vector per line.
- Each vector has a `file` field that names the file it came from.
- The `expected_message` field was dropped. The test does not read it.

## How to update

1. Download the files listed above from a newer commit.
2. Join them the same way and replace `vectors.json`.
3. Compare `api/purl_types.go` with `types/*-definition.json` of that commit.
4. Run `go test ./api -run TestPurlSpecOfficialVectors`.
5. Update the commit above and in `api/purl_types.go`.
