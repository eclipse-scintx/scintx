// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package ossindex

import (
	"errors"
	"testing"

	"github.com/eclipse-scintx/scintx/adapter"
)

// TestQualifiersSafeToRemove verifies that qualifiers which do not change
// which release is meant are removed, and the lookup goes ahead (#96).
func TestQualifiersSafeToRemove(t *testing.T) {
	for purl, wantCoord := range map[string]string{
		// File and build selectors of the same release.
		"pkg:maven/org.apache.commons/commons-text@1.9?type=jar&classifier=sources": "pkg:maven/org.apache.commons/commons-text@1.9",
		"pkg:gem/nokogiri@1.13.0?platform=x86_64-linux":                             "pkg:gem/nokogiri@1.13.0",
		"pkg:pypi/django@3.2?file_name=Django-3.2.tar.gz":                           "pkg:pypi/django@3.2",
		"pkg:npm/lodash@4.17.20?vcs_url=git%2Bhttps://github.com/lodash/lodash":     "pkg:npm/lodash@4.17.20",
		// The default registry, which OSS Index covers. Host case is ignored.
		"pkg:npm/lodash@4.17.20?repository_url=https://registry.npmjs.org":                          "pkg:npm/lodash@4.17.20",
		"pkg:pypi/django@3.2?repository_url=https://PyPI.org/simple":                                "pkg:pypi/django@3.2",
		"pkg:maven/org.apache.commons/commons-text@1.9?repository_url=repo.maven.apache.org/maven2": "pkg:maven/org.apache.commons/commons-text@1.9",
		// A subpath names a path inside the package and is removed.
		"pkg:golang/golang.org/x/text@v0.3.7#language": "pkg:golang/golang.org/x/text@v0.3.7",
	} {
		_, coord, err := validateAndMapPURL(purl)
		if err != nil || coord != wantCoord {
			t.Fatalf("%s: coord=%q err=%v, want %q", purl, coord, err, wantCoord)
		}
	}
}

// TestQualifiersThatIdentifyAPackageFailClosed verifies that the adapter does
// not remove a qualifier that says which package or version is meant. It used
// to remove all of them, so OSS Index answered for a different package (#96).
func TestQualifiersThatIdentifyAPackageFailClosed(t *testing.T) {
	for _, purl := range []string{
		// Another registry: public or private, OSS Index does not index it.
		"pkg:npm/lodash@4.17.20?repository_url=https://npm.internal.example",
		"pkg:pypi/django@3.2?repository_url=https://test.pypi.org/simple",
		// A look-alike host is not the default registry.
		"pkg:npm/lodash@4.17.20?repository_url=https://registry.npmjs.org.evil.example",
		// No registry is listed for this type, so any repository_url is refused.
		"pkg:rpm/fedora/openssl@3.0.8?repository_url=https://mirror.example",
		// Part of the version or of the package identity.
		"pkg:rpm/fedora/openssl@3.0.8?epoch=1",
		"pkg:conda/numpy@1.21.0?channel=conda-forge",
		// Unknown qualifiers are refused too. The adapter does not guess.
		"pkg:npm/lodash@4.17.20?flavor=custom",
		// One unsafe qualifier is enough, even next to a safe one.
		"pkg:maven/org.apache.commons/commons-text@1.9?type=jar&repository_url=https://nexus.internal.example",
	} {
		_, _, err := validateAndMapPURL(purl)
		var ae *adapter.AdapterError
		if !errors.As(err, &ae) || ae.Code != adapter.ErrUnsupportedInput || ae.Retryable {
			t.Fatalf("%s: expected non-retryable ErrUnsupportedInput, got %v", purl, err)
		}
	}
}
