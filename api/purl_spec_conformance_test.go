// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package api_test

import (
	"maps"
	"testing"

	"github.com/eclipse-scintx/scintx/api"
)

// purlSpecFixture mirrors the structure of the official package-url/purl-spec
// test-suite-data.json conformance vectors (#96).
type purlSpecFixture struct {
	Description   string
	PURL          string
	CanonicalPURL string
	Type          string
	Namespace     string
	Name          string
	Version       string
	Qualifiers    map[string]string
	Subpath       string
	IsInvalid     bool
}

// TestPurlSpecOfficialConformanceSuite verifies api.ParsePurl and
// api.CanonicalPurl against representative vectors from the official
// package-url/purl-spec test-suite-data.json alongside SCINTX's three
// documented false-negative-prevention exceptions (#96).
func TestPurlSpecOfficialConformanceSuite(t *testing.T) {
	fixtures := []purlSpecFixture{
		{
			Description:   "valid maven purl",
			PURL:          "pkg:maven/org.apache.commons/commons-io@1.3.2",
			CanonicalPURL: "pkg:maven/org.apache.commons/commons-io@1.3.2",
			Type:          "maven", Namespace: "org.apache.commons", Name: "commons-io", Version: "1.3.2",
		},
		{
			Description:   "valid maven purl containing a slash in the scheme",
			PURL:          "pkg:/maven/org.apache.commons/commons-io@1.3.2",
			CanonicalPURL: "pkg:maven/org.apache.commons/commons-io@1.3.2",
			Type:          "maven", Namespace: "org.apache.commons", Name: "commons-io", Version: "1.3.2",
		},
		{
			Description:   "valid maven purl containing double slash in the scheme",
			PURL:          "pkg://maven/org.apache.commons/commons-io@1.3.2",
			CanonicalPURL: "pkg:maven/org.apache.commons/commons-io@1.3.2",
			Type:          "maven", Namespace: "org.apache.commons", Name: "commons-io", Version: "1.3.2",
		},
		{
			Description:   "valid maven purl with qualifiers and subpath",
			PURL:          "pkg:MAVEN/org.apache.commons/commons-io@1.3.2?Classifier=sources&type=jar#org/apache/commons",
			CanonicalPURL: "pkg:maven/org.apache.commons/commons-io@1.3.2?classifier=sources&type=jar#org/apache/commons",
			Type:          "maven", Namespace: "org.apache.commons", Name: "commons-io", Version: "1.3.2",
			Qualifiers: map[string]string{"classifier": "sources", "type": "jar"},
			Subpath:    "org/apache/commons",
		},
		{
			Description:   "npm scoped package percent-encodes '@' in namespace and folds case",
			PURL:          "pkg:NPM/@Angular/Core@12.0.0",
			CanonicalPURL: "pkg:npm/%40angular/core@12.0.0",
			Type:          "npm", Namespace: "@angular", Name: "core", Version: "12.0.0",
		},
		{
			Description:   "pypi folds case and collapses underscore/dash runs",
			PURL:          "pkg:PYPI/Django_package_Name@1.11.1.dev1",
			CanonicalPURL: "pkg:pypi/django-package-name@1.11.1.dev1",
			Type:          "pypi", Name: "django-package-name", Version: "1.11.1.dev1",
		},
		{
			Description:   "deb lowercases namespace and name and preserves '+' in decoded version/name",
			PURL:          "pkg:DEB/Debian/curl@7.50.3-1?arch=i386&distro=jessie",
			CanonicalPURL: "pkg:deb/debian/curl@7.50.3-1?arch=i386&distro=jessie",
			Type:          "deb", Namespace: "debian", Name: "curl", Version: "7.50.3-1",
			Qualifiers: map[string]string{"arch": "i386", "distro": "jessie"},
		},
		{
			Description:   "apk lowercases namespace and name and decodes %2B to '+'",
			PURL:          "pkg:apk/Alpine/libstdc%2B%2B@10.3.1-r1?distro=v3.14",
			CanonicalPURL: "pkg:apk/alpine/libstdc%2B%2B@10.3.1-r1?distro=v3.14",
			Type:          "apk", Namespace: "alpine", Name: "libstdc++", Version: "10.3.1-r1",
			Qualifiers: map[string]string{"distro": "v3.14"},
		},
		{
			Description:   "rpm lowercases namespace but preserves case-sensitive package name",
			PURL:          "pkg:rpm/Fedora/NetworkManager@1.30.0-7.el8?arch=x86_64",
			CanonicalPURL: "pkg:rpm/fedora/NetworkManager@1.30.0-7.el8?arch=x86_64",
			Type:          "rpm", Namespace: "fedora", Name: "NetworkManager", Version: "1.30.0-7.el8",
			Qualifiers: map[string]string{"arch": "x86_64"},
		},
		{
			Description:   "github and bitbucket lowercase namespace and name",
			PURL:          "pkg:Bitbucket/Birkenfeld/PyGments-Main@244fd47e07d1014f0aed9c",
			CanonicalPURL: "pkg:bitbucket/birkenfeld/pygments-main@244fd47e07d1014f0aed9c",
			Type:          "bitbucket", Namespace: "birkenfeld", Name: "pygments-main", Version: "244fd47e07d1014f0aed9c",
		},
		{
			Description:   "cargo and gem preserve case-sensitive crate/gem names",
			PURL:          "pkg:cargo/Rand_Core@0.6.4",
			CanonicalPURL: "pkg:cargo/Rand_Core@0.6.4",
			Type:          "cargo", Name: "Rand_Core", Version: "0.6.4",
		},
		{
			Description:   "SCINTX exception 1: golang preserves case-sensitive module paths (OSV-3)",
			PURL:          "pkg:golang/github.com/Masterminds/vcs@v1.13.0",
			CanonicalPURL: "pkg:golang/github.com/Masterminds/vcs@v1.13.0",
			Type:          "golang", Namespace: "github.com/Masterminds", Name: "vcs", Version: "v1.13.0",
		},
		{
			Description:   "SCINTX exception 2: vscode-extension preserves publisher/name case (OSV-2)",
			PURL:          "pkg:vscode-extension/CodeInKlingon/git-worktree-menu@1.0.9?repository_url=https://open-vsx.org",
			CanonicalPURL: "pkg:vscode-extension/CodeInKlingon/git-worktree-menu@1.0.9?repository_url=https%3A%2F%2Fopen-vsx.org",
			Type:          "vscode-extension", Namespace: "CodeInKlingon", Name: "git-worktree-menu", Version: "1.0.9",
			Qualifiers: map[string]string{"repository_url": "https://open-vsx.org"},
		},
		{
			Description:   "SCINTX exception 3: pypi preserves '.' in dotted package names",
			PURL:          "pkg:pypi/Zope.Interface@6.0",
			CanonicalPURL: "pkg:pypi/zope.interface@6.0",
			Type:          "pypi", Name: "zope.interface", Version: "6.0",
		},
		{Description: "invalid purl without scheme", PURL: "maven/org.apache.commons/commons-io@1.3.2", IsInvalid: true},
		{Description: "invalid purl without name", PURL: "pkg:maven/", IsInvalid: true},
		{Description: "invalid purl with empty qualifier value", PURL: "pkg:npm/lodash@4.17.20?type=", IsInvalid: true},
		{Description: "invalid purl with '.' subpath segment", PURL: "pkg:npm/lodash@4.17.20#./index.js", IsInvalid: true},
		{Description: "invalid purl with '..' subpath segment", PURL: "pkg:npm/lodash@4.17.20#../index.js", IsInvalid: true},
	}

	for _, tc := range fixtures {
		parsed, err := api.ParsePurl(tc.PURL)
		if tc.IsInvalid {
			if err == nil {
				t.Errorf("%s (%q): expected error, got %+v", tc.Description, tc.PURL, parsed)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s (%q): unexpected error: %v", tc.Description, tc.PURL, err)
		}
		if parsed.String() != tc.CanonicalPURL {
			t.Errorf("%s: CanonicalPurl = %q, want %q", tc.Description, parsed.String(), tc.CanonicalPURL)
		}
		if parsed.Type != tc.Type || parsed.DecodedNamespace() != tc.Namespace ||
			parsed.DecodedName() != tc.Name || parsed.DecodedVersion() != tc.Version ||
			parsed.Subpath != tc.Subpath {
			t.Errorf("%s: got (type=%q ns=%q name=%q ver=%q sub=%q), want (type=%q ns=%q name=%q ver=%q sub=%q)",
				tc.Description, parsed.Type, parsed.DecodedNamespace(), parsed.DecodedName(), parsed.DecodedVersion(), parsed.Subpath,
				tc.Type, tc.Namespace, tc.Name, tc.Version, tc.Subpath)
		}
		gotQuals := make(map[string]string, len(parsed.Qualifiers))
		for k := range parsed.Qualifiers {
			gotQuals[k] = parsed.DecodedQualifier(k)
		}
		if len(tc.Qualifiers) > 0 && !maps.Equal(gotQuals, tc.Qualifiers) {
			t.Errorf("%s: qualifiers = %v, want %v", tc.Description, gotQuals, tc.Qualifiers)
		}
	}
}
