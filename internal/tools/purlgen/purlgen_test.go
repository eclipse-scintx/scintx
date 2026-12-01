// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/eclipse-scintx/scintx/api"
)

// repoRoot is the repository root, seen from this package directory.
const repoRoot = "../../.."

// onlineEnv turns on the test that talks to GitHub.
const onlineEnv = "SCINTX_PURL_SPEC_ONLINE"

// minExpectedTypes guards against an emptied definitions directory. The
// spec has dozens of types, so fewer than this means files are missing.
const minExpectedTypes = 40

// gitCommitHashLen is the length of a full SHA-1 git commit hash in hex.
const gitCommitHashLen = 40

// unix removes carriage returns, so a Windows checkout compares equal.
func unix(b []byte) []byte { return bytes.ReplaceAll(b, []byte("\r"), nil) }

// TestGeneratedFileIsCurrent checks that api/purl_types_gen.go is exactly
// what the generator writes for the stored definitions. It fails when
// someone edits the generated file by hand, or changes a stored definition
// or the generator without regenerating. It needs no network.
func TestGeneratedFileIsCurrent(t *testing.T) {
	defs, commit, err := loadDefinitions(filepath.Join(repoRoot, filepath.FromSlash(definitionsDir)))
	if err != nil {
		t.Fatal(err)
	}
	if len(defs) < minExpectedTypes || len(commit) != gitCommitHashLen {
		t.Fatalf("stored definitions look incomplete: %d types, commit %q", len(defs), commit)
	}
	want, err := renderGo(defs, commit)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(generatedFile)))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(unix(got), unix(want)) {
		t.Fatalf("%s is out of date; run ./scripts/gen-purl-types.sh", generatedFile)
	}
}

// TestNoDataIsLost checks the compiled Go values against the source files.
// Each definition in package api is written back as JSON and compared with
// the stored file as plain data. They must be equal: every field, every
// nested object, and every list entry of the source is in the Go code.
func TestNoDataIsLost(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join(repoRoot, filepath.FromSlash(definitionsDir), "*"+definitionSuffix))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no stored definitions found (err %v)", err)
	}
	for _, p := range paths {
		typ := strings.TrimSuffix(filepath.Base(p), definitionSuffix)
		def, ok := api.PurlTypeDefinitionFor(typ)
		if !ok {
			t.Errorf("%s: type is missing from the generated code", typ)
			continue
		}
		compiled, err := json.Marshal(def)
		if err != nil {
			t.Fatal(err)
		}
		source, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		var got, want any
		if err := json.Unmarshal(compiled, &got); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(source, &want); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: the generated Go value differs from the source file\n got  %s\n want %s", typ, compiled, unix(source))
		}
	}
}

// TestDecodeIsStrict checks the promise that no upstream data is dropped: a
// field the Go types do not know must be an error, at any nesting depth.
func TestDecodeIsStrict(t *testing.T) {
	for _, doc := range []string{
		`{"type":"x","brand_new_field":1}`,
		`{"type":"x","name_definition":{"requirement":"required","brand_new_field":1}}`,
		`{"type":"x","repository":{"use_repository":true,"brand_new_field":1}}`,
		`{"type":"x","qualifiers_definition":[{"key":"k","brand_new_field":1}]}`,
		`{"description":"a definition without a type"}`,
	} {
		if _, err := decodeDefinition([]byte(doc)); err == nil {
			t.Errorf("expected an error for %s", doc)
		}
	}
	if _, err := decodeDefinition([]byte(`{"type":"x","name_definition":{"case_sensitive":false}}`)); err != nil {
		t.Errorf("unexpected error for a valid definition: %v", err)
	}
}

// TestUpstreamDefinitionsUnchanged asks GitHub for the current definitions
// and compares them, byte for byte, with the stored ones. It reports every
// added, removed, and changed file.
//
// It is skipped unless SCINTX_PURL_SPEC_ONLINE=1, because the normal test
// run must work without a network. Run it with:
//
//	./scripts/gen-purl-types.sh --check
func TestUpstreamDefinitionsUnchanged(t *testing.T) {
	if os.Getenv(onlineEnv) != "1" {
		t.Skipf("set %s=1 to compare with package-url/purl-spec on GitHub", onlineEnv)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	upstream, commit, err := fetchDefinitions(ctx, http.DefaultClient, "main")
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(repoRoot, filepath.FromSlash(definitionsDir))
	storedCommit, err := os.ReadFile(filepath.Join(dir, commitFile))
	if err != nil {
		t.Fatal(err)
	}
	paths, err := filepath.Glob(filepath.Join(dir, "*"+definitionSuffix))
	if err != nil {
		t.Fatal(err)
	}

	var diffs []string
	seen := map[string]bool{}
	for _, p := range paths {
		name := filepath.Base(p)
		seen[name] = true
		stored, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		switch latest, ok := upstream[name]; {
		case !ok:
			diffs = append(diffs, "removed upstream: "+name)
		case !bytes.Equal(unix(stored), unix(latest)):
			diffs = append(diffs, "changed upstream: "+name)
		}
	}
	for name := range upstream {
		if !seen[name] {
			diffs = append(diffs, "added upstream:   "+name)
		}
	}
	sort.Strings(diffs)
	if len(diffs) > 0 {
		t.Fatalf("the purl-spec type definitions changed (stored %s, upstream %s):\n  %s\nrun ./scripts/gen-purl-types.sh --update, then the tests",
			strings.TrimSpace(string(storedCommit)), commit, strings.Join(diffs, "\n  "))
	}
	t.Logf("unchanged: %d definitions, upstream is at %s", len(upstream), commit)
}
