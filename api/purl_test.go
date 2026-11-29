// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0
package api_test

import (
	"strings"
	"testing"

	"github.com/eclipse-scintx/scintx/api"
)

func TestCanonicalPurl_LowercasesPyPI(t *testing.T) {
	got, err := api.CanonicalPurl("pkg:PYPI/Requests@2.32.3")
	if err != nil {
		t.Fatal(err)
	}
	want := "pkg:pypi/requests@2.32.3"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestCanonicalPurl_DecodesAndFoldsCase(t *testing.T) {
	cases := map[string]string{
		// Encoded and raw scope are the same package.
		"pkg:npm/%40angular/core@1.0.0": "pkg:npm/%40angular/core@1.0.0",
		"pkg:npm/@angular/core@1.0.0":   "pkg:npm/%40angular/core@1.0.0",
		// GitHub names are not case sensitive.
		"pkg:github/Org/Repo@1": "pkg:github/org/repo@1",
		// Go module paths, RubyGems names, and RPM package names are case-sensitive (#96).
		"pkg:golang/github.com/Masterminds/vcs@1.13.0":  "pkg:golang/github.com/Masterminds/vcs@1.13.0",
		"pkg:gem/RedCloth@4.2.9":                        "pkg:gem/RedCloth@4.2.9",
		"pkg:rpm/AlmaLinux/NetworkManager@1.30.0-7.el8": "pkg:rpm/almalinux/NetworkManager@1.30.0-7.el8",
		"pkg:apk/ALPINE/OpenSSL@1.1.1k-r0?distro=v3.14": "pkg:apk/alpine/openssl@1.1.1k-r0?distro=v3.14",
		"pkg:pub/HTTP@0.13.0":                           "pkg:pub/http@0.13.0",
		// PyPI package names fold case and collapse runs of '_' and '-' (#96).
		"pkg:pypi/Django_Debug_Toolbar@3.2": "pkg:pypi/django-debug-toolbar@3.2",
		"pkg:pypi/My__Custom---Pkg@1.0.0":   "pkg:pypi/my-custom-pkg@1.0.0",
		// "." is a separator too, as the pypi type definition says. It used
		// to be kept. That was a deviation from the specification.
		"pkg:pypi/zope.interface@6.0": "pkg:pypi/zope-interface@6.0",
		// "+" is not unreserved, so the canonical form encodes it.
		"pkg:npm/foo@1.0.0+build": "pkg:npm/foo@1.0.0%2Bbuild",
		// ":" is never percent-encoded (clause 5.4). It used to become "%3A".
		"pkg:deb/debian/attr@1%3A2.4.47-2": "pkg:deb/debian/attr@1:2.4.47-2",
		// npm names are case sensitive. They used to be lowercased.
		"pkg:npm/@Angular/Core@1.0.0": "pkg:npm/%40Angular/Core@1.0.0",
		// vscode-extension is not case sensitive.
		"pkg:vscode-extension/Acme/Theme-Pro@1.0.0": "pkg:vscode-extension/acme/theme-pro@1.0.0",
		// A space is written as "%20". It used to be refused.
		"pkg:nuget/Foo@1.0.0%20Final": "pkg:nuget/Foo@1.0.0%20Final",
		// The version starts at the last "@". An "@" in the name is encoded.
		"pkg:npm/lodash@1.0.0@2.0.0": "pkg:npm/lodash%401.0.0@2.0.0",
		// An empty version or an empty qualifier value means "not there".
		"pkg:npm/lodash@":             "pkg:npm/lodash",
		"pkg:npm/lodash@1.0.0?type=":  "pkg:npm/lodash@1.0.0",
		"pkg:npm/lodash@1.0.0#/a//b/": "pkg:npm/lodash@1.0.0#a/b",
	}
	for in, want := range cases {
		got, err := api.CanonicalPurl(in)
		if err != nil {
			t.Fatalf("CanonicalPurl(%q): %v", in, err)
		}
		if got != want {
			t.Fatalf("CanonicalPurl(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCanonicalPurl_SortsQualifiers(t *testing.T) {
	got, err := api.CanonicalPurl("pkg:npm/foo@1.0.0?b=2&a=1")
	if err != nil {
		t.Fatal(err)
	}
	want := "pkg:npm/foo@1.0.0?a=1&b=2"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestCanonicalPurl_RejectsMaliciousInputs(t *testing.T) {
	cases := []string{
		"not-a-purl",
		"pkg:npm/lodash@4.17.20\r\nInjected: header",
		"pkg:npm/lodash@4.17.20 with space",
		"pkg:npm/../etc/passwd@1.0.0",
		"pkg:npm/%2e%2e/etc/passwd@1.0.0",
		"pkg:npm/%2E%2E/etc/passwd@1.0.0",
		"pkg:npm/lodash@1.0.0#../secret",
		"pkg:npm/lodash@1.0.0#%2e%2e/secret",
		"pkg:npm/lodash@1.0.0#%ZZ",
		"pkg:123invalid/lodash@1.0.0",
		"pkg:npm/lodash@1.0.0?a=1&a=2",
		// An encoded control character is refused after decoding.
		"pkg:npm/lodash@1.0.0%0AInjected",
		// Type rules: a required namespace, a prohibited namespace.
		"pkg:maven/commons-io@1.3.2",
		"pkg:pypi/acme/requests@2.32.3",
		// "+" is not allowed in a type.
		"pkg:c++/lodash@1.0.0",
		"pkg:npm/" + strings.Repeat("a", api.MaxPurlLength),
	}
	for _, tc := range cases {
		if _, err := api.CanonicalPurl(tc); err == nil {
			t.Fatalf("expected CanonicalPurl(%q) to fail closed", tc)
		}
	}
}

func TestPurlTypeAndVersion(t *testing.T) {
	typ, err := api.PurlType("pkg:npm/left-pad@1.3.0")
	if err != nil || typ != "npm" {
		t.Fatalf("type=%q err=%v", typ, err)
	}
	ver, ok, err := api.PurlVersion("pkg:npm/left-pad@1.3.0")
	if err != nil || !ok || ver != "1.3.0" {
		t.Fatalf("ver=%q ok=%v err=%v", ver, ok, err)
	}
}
