// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

// Command purlgen turns the Package URL type definitions of
// package-url/purl-spec into Go code (#96).
//
// It works in two steps, so that the build never needs the network:
//
//  1. With -update it downloads types/*-definition.json from GitHub and
//     stores the files, unchanged, in api/testdata/purl-spec/types/.
//  2. It always reads the stored files and writes api/purl_types_gen.go.
//
// Run it from the repository root, or use ./scripts/gen-purl-types.sh.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/eclipse-scintx/scintx/api"
)

const (
	// definitionsDir holds the definition files as downloaded.
	definitionsDir = "api/testdata/purl-spec/types"
	// commitFile names the purl-spec commit the stored files came from.
	commitFile = "COMMIT"
	// generatedFile is the Go file this tool writes.
	generatedFile = "api/purl_types_gen.go"
	// definitionSuffix is the file name ending of a type definition.
	definitionSuffix = "-definition.json"
	// The files this tool writes are source files of the repository. They
	// get the same permissions as every other source file: readable by
	// all, writable by the owner.
	sourceFileMode = 0o644
	sourceDirMode  = 0o755
)

func main() {
	update := flag.Bool("update", false, "download the definitions from GitHub before generating")
	ref := flag.String("ref", "main", "purl-spec branch, tag, or commit to download with -update")
	root := flag.String("root", ".", "repository root")
	flag.Parse()
	if err := run(*root, *update, *ref); err != nil {
		fmt.Fprintln(os.Stderr, "purlgen:", err)
		os.Exit(1)
	}
}

func run(root string, update bool, ref string) error {
	dir := filepath.Join(root, filepath.FromSlash(definitionsDir))
	if update {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		files, commit, err := fetchDefinitions(ctx, http.DefaultClient, ref)
		if err != nil {
			return err
		}
		if err := storeDefinitions(dir, files, commit); err != nil {
			return err
		}
		fmt.Printf("stored %d definitions from purl-spec@%s\n", len(files), commit)
	}
	defs, commit, err := loadDefinitions(dir)
	if err != nil {
		return err
	}
	src, err := renderGo(defs, commit)
	if err != nil {
		return err
	}
	out := filepath.Join(root, filepath.FromSlash(generatedFile))
	if err := os.WriteFile(out, src, sourceFileMode); err != nil {
		return err
	}
	fmt.Printf("wrote %s (%d types)\n", generatedFile, len(defs))
	return nil
}

// storeDefinitions replaces the stored definition files with files. Old
// files are removed first, so a type that upstream deleted does not stay.
func storeDefinitions(dir string, files map[string][]byte, commit string) error {
	old, err := filepath.Glob(filepath.Join(dir, "*"+definitionSuffix))
	if err != nil {
		return err
	}
	for _, f := range old {
		if err := os.Remove(f); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(dir, sourceDirMode); err != nil {
		return err
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, sourceFileMode); err != nil {
			return err
		}
	}
	return os.WriteFile(filepath.Join(dir, commitFile), []byte(commit+"\n"), sourceFileMode)
}

// loadDefinitions reads the stored definition files, sorted by type, and the
// commit they came from.
func loadDefinitions(dir string) ([]api.PurlTypeDefinition, string, error) {
	commit, err := os.ReadFile(filepath.Join(dir, commitFile))
	if err != nil {
		return nil, "", fmt.Errorf("no stored definitions; run with -update: %w", err)
	}
	paths, err := filepath.Glob(filepath.Join(dir, "*"+definitionSuffix))
	if err != nil {
		return nil, "", err
	}
	defs := make([]api.PurlTypeDefinition, 0, len(paths))
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, "", err
		}
		def, err := decodeDefinition(data)
		if err != nil {
			return nil, "", fmt.Errorf("%s: %w", filepath.Base(p), err)
		}
		// The file name and the "type" field must agree. A mismatch would
		// put the definition under the wrong key.
		if want := strings.TrimSuffix(filepath.Base(p), definitionSuffix); def.Type != want {
			return nil, "", fmt.Errorf("%s: type is %q, want %q", filepath.Base(p), def.Type, want)
		}
		defs = append(defs, def)
	}
	sort.Slice(defs, func(i, j int) bool { return defs[i].Type < defs[j].Type })
	return defs, strings.TrimSpace(string(commit)), nil
}

// decodeDefinition reads one definition file. It is strict on purpose: a
// field that api.PurlTypeDefinition does not know is an error. That way a
// new upstream field is noticed and gets a place in the Go types, instead of
// being dropped without a word.
func decodeDefinition(data []byte) (api.PurlTypeDefinition, error) {
	var def api.PurlTypeDefinition
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&def); err != nil {
		return def, err
	}
	if def.Type == "" {
		return def, fmt.Errorf("the definition has no type")
	}
	return def, nil
}
