// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package osv

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/eclipse-scintx/scintx/adapter"
	"github.com/eclipse-scintx/scintx/api"
)

// These tests cover OSV-6 and OSV-7 in docs/CONFORMANCE.md, and the way the
// client's spelling reaches the VS Code rules (OSV-2) now that the canonical
// PURL of a vscode-extension is lowercase (#96).

// TestOSVRefusesQualifiersItIgnores checks OSV-6: a qualifier that OSV.dev
// does not read must stop the evaluation before any request is sent.
func TestOSVRefusesQualifiersItIgnores(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected upstream call to %s", r.URL.Path)
	}))
	defer srv.Close()
	a := NewAdapter(Config{BaseURL: srv.URL}, srv.Client())

	for _, purl := range []string{
		// A private registry. OSV would answer for the public package.
		"pkg:npm/lodash@4.17.20?repository_url=https://npm.internal.example",
		"pkg:maven/org.acme/core@1.0.0?repository_url=https://nexus.acme.example/repo",
		// A qualifier with no known meaning may name a different package.
		"pkg:npm/lodash@4.17.20?flavor=patched",
		// distro only means something on OS package types.
		"pkg:npm/lodash@4.17.20?distro=bullseye",
	} {
		_, err := a.Evaluate(context.Background(), adapter.EvaluationRequest{
			Artifact:              adapter.ArtifactInput{PURL: purl},
			RequestedCapabilities: []adapter.Capability{adapter.CapabilityVulnerabilities},
		})
		var ae *adapter.AdapterError
		if !errors.As(err, &ae) || ae.Code != adapter.ErrUnsupportedInput || ae.Retryable {
			t.Fatalf("%s: expected non-retryable ErrUnsupportedInput, got %v", purl, err)
		}
	}
}

// TestOSVQueryPURLQualifiers checks which PURL is sent to OSV for qualifiers
// that are fine: the default registry, file selection, and distro (OSV-7).
func TestOSVQueryPURLQualifiers(t *testing.T) {
	for in, want := range map[string]string{
		// OSV-7: "debian-11" is rewritten to the form OSV knows.
		"pkg:deb/debian/curl@7.74.0-1.3?distro=debian-11": "pkg:deb/debian/curl@7.74.0-1.3?distro=11",
		// A codename, a bare number, and another distro are sent unchanged.
		"pkg:deb/debian/curl@7.74.0-1.3?distro=bullseye":             "pkg:deb/debian/curl@7.74.0-1.3?distro=bullseye",
		"pkg:deb/debian/curl@7.74.0-1.3?distro=11":                   "pkg:deb/debian/curl@7.74.0-1.3?distro=11",
		"pkg:deb/ubuntu/curl@7.68.0-1ubuntu2?distro=ubuntu-20.04":    "pkg:deb/ubuntu/curl@7.68.0-1ubuntu2?distro=ubuntu-20.04",
		"pkg:deb/debian/attr@1:2.4.47-2?arch=amd64&distro=debian-11": "pkg:deb/debian/attr@1:2.4.47-2?arch=amd64&distro=11",
	} {
		cp, err := adapter.ParseVersionedPURL(AdapterSlug, in, supportedPURLTypes)
		if err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		plan, err := adaptPURL(cp)
		if err != nil {
			t.Fatalf("%s: adaptPURL: %v", in, err)
		}
		if plan.QueryPURL != want {
			t.Fatalf("%s: QueryPURL = %q, want %q", in, plan.QueryPURL, want)
		}
	}

	// Accepted without an error: default registry and file selection.
	for _, purl := range []string{
		"pkg:npm/lodash@4.17.20?repository_url=https://registry.npmjs.org",
		"pkg:maven/org.apache.commons/commons-text@1.9?classifier=sources&type=jar",
		"pkg:rpm/almalinux/bind@9.11.36-3.el8?arch=x86_64&distro=almalinux-8&epoch=32",
	} {
		cp, err := adapter.ParseVersionedPURL(AdapterSlug, purl, supportedPURLTypes)
		if err != nil {
			t.Fatalf("%s: %v", purl, err)
		}
		if _, err := adaptPURL(cp); err != nil {
			t.Fatalf("%s: expected to be accepted, got %v", purl, err)
		}
	}
}

// TestVSCodeSubmittedSpelling checks OSV-2 on the path the gateway really
// uses: the canonical purl is lowercase and the client's spelling arrives in
// ArtifactInput.SubmittedPURL.
func TestVSCodeSubmittedSpelling(t *testing.T) {
	var names []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q QueryRequest
		_ = json.NewDecoder(r.Body).Decode(&q)
		if q.Package != nil {
			names = append(names, q.Package.Name)
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	a := NewAdapter(Config{BaseURL: srv.URL}, srv.Client())

	// What the gateway stores for a mixed-case submission.
	art, err := api.ValidateAndNormalizeArtifact(api.ArtifactInput{PURL: "pkg:vscode-extension/Acme/Theme-Pro@1.0.2"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if art.PURL != "pkg:vscode-extension/acme/theme-pro@1.0.2" || art.SubmittedPURL == "" {
		t.Fatalf("unexpected normalized artifact: %+v", art)
	}
	for _, tc := range []struct {
		artifact adapter.ArtifactInput
		want     []string
	}{
		// Mixed case: the client's spelling first, then lowercase.
		{art, []string{"Acme.Theme-Pro", "acme.theme-pro"}},
		// Already lowercase: one query is enough.
		{adapter.ArtifactInput{PURL: "pkg:vscode-extension/acme/theme-pro@1.0.2"}, []string{"acme.theme-pro"}},
	} {
		names = nil
		if _, err := a.Evaluate(context.Background(), adapter.EvaluationRequest{
			Artifact:              tc.artifact,
			RequestedCapabilities: []adapter.Capability{adapter.CapabilityThreats},
		}); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(names, tc.want) {
			t.Fatalf("queried names = %v, want %v", names, tc.want)
		}
	}
}
