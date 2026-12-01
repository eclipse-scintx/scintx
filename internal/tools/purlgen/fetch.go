// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package main

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"strings"
)

// specArchiveURL is the source archive of package-url/purl-spec at one git
// ref (a branch, a tag, or a commit). One request gets every file, and it
// does not count against the GitHub API rate limit.
const specArchiveURL = "https://codeload.github.com/package-url/purl-spec/tar.gz/"

// maxDefinitionBytes caps one definition file. The real files are a few
// kilobytes. The cap keeps a broken or hostile archive from filling memory.
const maxDefinitionBytes = 1 << 20

// fetchDefinitions downloads the type definition files of purl-spec at ref.
//
// It returns the files by base name ("maven-definition.json") with their
// bytes unchanged, and the full commit hash the ref pointed at. The hash
// comes from the archive itself: git writes it into the archive header.
func fetchDefinitions(ctx context.Context, client *http.Client, ref string) (map[string][]byte, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, specArchiveURL+ref, nil)
	if err != nil {
		return nil, "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("download purl-spec@%s: %w", ref, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("download purl-spec@%s: HTTP %d", ref, resp.StatusCode)
	}
	gz, err := gzip.NewReader(resp.Body)
	if err != nil {
		return nil, "", fmt.Errorf("read purl-spec archive: %w", err)
	}
	return readDefinitions(tar.NewReader(gz))
}

// readDefinitions picks the definition files and the commit hash out of a
// purl-spec source archive.
func readDefinitions(tr *tar.Reader) (map[string][]byte, string, error) {
	files := map[string][]byte{}
	commit := ""
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, "", fmt.Errorf("read purl-spec archive: %w", err)
		}
		// "git archive" stores the commit hash as a comment in the global
		// header, the first entry of the archive.
		if hdr.Typeflag == tar.TypeXGlobalHeader {
			commit = hdr.PAXRecords["comment"]
			continue
		}
		if !isDefinitionEntry(hdr) {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(tr, maxDefinitionBytes+1))
		if err != nil {
			return nil, "", fmt.Errorf("read %s: %w", hdr.Name, err)
		}
		if len(data) > maxDefinitionBytes {
			return nil, "", fmt.Errorf("%s is larger than %d bytes", hdr.Name, maxDefinitionBytes)
		}
		files[path.Base(hdr.Name)] = data
	}
	if len(files) == 0 {
		return nil, "", errors.New("the purl-spec archive holds no types/*-definition.json file")
	}
	if strings.TrimSpace(commit) == "" {
		return nil, "", errors.New("the purl-spec archive does not name its commit")
	}
	return files, commit, nil
}

// isDefinitionEntry reports whether an archive entry is a type definition:
// a regular file directly inside "types", such as
// "purl-spec-<ref>/types/maven-definition.json".
func isDefinitionEntry(hdr *tar.Header) bool {
	ok, _ := path.Match("*/types/*"+definitionSuffix, hdr.Name)
	return ok && hdr.Typeflag == tar.TypeReg
}
