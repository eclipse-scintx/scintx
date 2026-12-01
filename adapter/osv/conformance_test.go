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
)

// TestOSVPURLConformanceMatrix verifies how the OSV adapter handles every
// place where OSV does not conform to the PURL specification, as documented in
// docs/CONFORMANCE.md (OSV-1 through OSV-5), and that it records the fallback
// query provenance in ProviderReport.ResponseMetadata (#96, #98).
func TestOSVPURLConformanceMatrix(t *testing.T) {
	// Simulate OSV.dev's real non-conforming behavior:
	// - PURL queries for vscode-extension, mixed-case golang, and alpine ?distro= return {}
	// - Only the exact ecosystem+name+version fallback queries match.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q QueryRequest
		_ = json.NewDecoder(r.Body).Decode(&q)
		if q.Package == nil || q.Package.PURL != "" {
			_, _ = w.Write([]byte(`{}`))
			return
		}
		switch {
		case q.Package.Ecosystem == "VSCode:https://open-vsx.org" && q.Package.Name == "CodeInKlingon.git-worktree-menu" && q.Version == "1.0.9":
			_, _ = w.Write([]byte(`{"vulns":[{"id":"MAL-2025-191158","summary":"Malicious Open VSX extension"}]}`))
		case q.Package.Ecosystem == "VSCode:https://open-vsx.org" && q.Package.Name == "aquasecurityofficial.trivy-vulnerability-scanner" && q.Version == "1.8.12":
			_, _ = w.Write([]byte(`{"vulns":[{"id":"MAL-2026-2230","summary":"Compromised Open VSX extension"}]}`))
		case q.Package.Ecosystem == "VSCode" && q.Package.Name == "DualCase.Ext" && q.Version == "1.0.0":
			_, _ = w.Write([]byte(`{"vulns":[{"id":"MAL-2026-0001","summary":"First finding"}]}`))
		case q.Package.Ecosystem == "VSCode" && q.Package.Name == "dualcase.ext" && q.Version == "1.0.0":
			_, _ = w.Write([]byte(`{"vulns":[{"id":"MAL-2026-0001","summary":"Duplicate"},{"id":"MAL-2026-0002","summary":"Second finding"}]}`))
		case q.Package.Ecosystem == "Go" && q.Package.Name == "github.com/Masterminds/vcs" && q.Version == "1.13.0":
			_, _ = w.Write([]byte(`{"vulns":[{"id":"GHSA-6635-c626-vj4r","summary":"Command injection in Masterminds/vcs"}]}`))
		case q.Package.Ecosystem == "Alpine:v3.14" && q.Package.Name == "libstdc++" && q.Version == "10.3.1-r1":
			_, _ = w.Write([]byte(`{"vulns":[{"id":"ALPINE-CVE-2021-0001","summary":"libstdc++ issue"}]}`))
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer srv.Close()

	a := NewAdapter(Config{BaseURL: srv.URL}, srv.Client())

	cases := []struct {
		id          string
		purl        string
		cap         adapter.Capability
		chk         adapter.Check
		wantFinding string
		wantEco     string
		wantPkg     string
		wantTried   []string
	}{
		{
			id:          "OSV-1/OSV-2 (mixed-case Open VSX extension)",
			purl:        "pkg:vscode-extension/CodeInKlingon/git-worktree-menu@1.0.9?repository_url=https://open-vsx.org",
			cap:         adapter.CapabilityThreats,
			chk:         adapter.CheckMalware,
			wantFinding: "MAL-2025-191158",
			wantEco:     "VSCode:https://open-vsx.org",
			wantPkg:     "CodeInKlingon.git-worktree-menu",
			wantTried: []string{
				"VSCode:https://open-vsx.org/CodeInKlingon.git-worktree-menu",
				"VSCode:https://open-vsx.org/codeinklingon.git-worktree-menu",
			},
		},
		{
			id:          "OSV-2 (mixed-case input falling back to lowercase Open VSX record)",
			purl:        "pkg:vscode-extension/AquaSecurityOfficial/Trivy-Vulnerability-Scanner@1.8.12?repository_url=https://open-vsx.org",
			cap:         adapter.CapabilityThreats,
			chk:         adapter.CheckMalware,
			wantFinding: "MAL-2026-2230",
			wantEco:     "VSCode:https://open-vsx.org",
			wantPkg:     "aquasecurityofficial.trivy-vulnerability-scanner",
			wantTried: []string{
				"VSCode:https://open-vsx.org/AquaSecurityOfficial.Trivy-Vulnerability-Scanner",
				"VSCode:https://open-vsx.org/aquasecurityofficial.trivy-vulnerability-scanner",
			},
		},
		{
			id:          "OSV-3 (mixed-case Go module path with @v prefix)",
			purl:        "pkg:golang/github.com/Masterminds/vcs@v1.13.0",
			cap:         adapter.CapabilityVulnerabilities,
			chk:         adapter.CheckKnownVulnerabilities,
			wantFinding: "GHSA-6635-c626-vj4r",
			wantEco:     "Go",
			wantPkg:     "github.com/Masterminds/vcs",
			wantTried:   []string{"Go/github.com/Masterminds/vcs"},
		},
		{
			id:          "OSV-4/OSV-5 (Alpine ?distro= qualifier with percent-encoded '+' in package name)",
			purl:        "pkg:apk/alpine/libstdc%2B%2B@10.3.1-r1?distro=3.14",
			cap:         adapter.CapabilityVulnerabilities,
			chk:         adapter.CheckKnownVulnerabilities,
			wantFinding: "ALPINE-CVE-2021-0001",
			wantEco:     "Alpine:v3.14",
			wantPkg:     "libstdc++",
			wantTried:   []string{"Alpine:v3.14/libstdc++"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			res, err := a.Evaluate(context.Background(), adapter.EvaluationRequest{
				ProviderRunID:         "run-conformance",
				Artifact:              adapter.ArtifactInput{PURL: tc.purl},
				RequestedCapabilities: []adapter.Capability{tc.cap},
			})
			if err != nil {
				t.Fatalf("Evaluate failed: %v", err)
			}
			findings := res.Report.Capabilities[tc.cap].Checks[tc.chk].Findings
			if len(findings) != 1 || findings[0].ID != tc.wantFinding {
				t.Fatalf("findings = %+v, want [%s]", findings, tc.wantFinding)
			}
			meta := res.Report.ResponseMetadata
			if meta[adapter.RespMetaKeyFallbackEcosystem] != tc.wantEco || meta[adapter.RespMetaKeyFallbackPackageName] != tc.wantPkg {
				t.Fatalf("fallback provenance = (%v, %v), want (%s, %s)", meta[adapter.RespMetaKeyFallbackEcosystem], meta[adapter.RespMetaKeyFallbackPackageName], tc.wantEco, tc.wantPkg)
			}
			if tried, _ := meta[adapter.RespMetaKeyFallbackQueries].([]string); !slices.Equal(tried, tc.wantTried) {
				t.Fatalf("fallbackQueries = %v, want %v", tried, tc.wantTried)
			}
		})
	}

	t.Run("OSV-4 (Alpine PURL without ?distro= fails closed)", func(t *testing.T) {
		var ae *adapter.AdapterError
		if _, err := a.Evaluate(context.Background(), adapter.EvaluationRequest{
			Artifact:              adapter.ArtifactInput{PURL: "pkg:apk/alpine/openssl@1.1.1k-r0"},
			RequestedCapabilities: []adapter.Capability{adapter.CapabilityVulnerabilities},
		}); !errors.As(err, &ae) || ae.Code != adapter.ErrUnsupportedInput || ae.Retryable {
			t.Fatalf("expected non-retryable ErrUnsupportedInput, got %v", err)
		}
	})

	t.Run("fallback queries of both spellings are joined, each record once (#96)", func(t *testing.T) {
		res, err := a.Evaluate(context.Background(), adapter.EvaluationRequest{
			Artifact:              adapter.ArtifactInput{PURL: "pkg:vscode-extension/DualCase/Ext@1.0.0"},
			RequestedCapabilities: []adapter.Capability{adapter.CapabilityThreats},
		})
		if err != nil {
			t.Fatalf("Evaluate failed: %v", err)
		}
		findings := res.Report.Capabilities[adapter.CapabilityThreats].Checks[adapter.CheckMalware].Findings
		if len(findings) != 2 || findings[0].ID != "MAL-2026-0001" || findings[1].ID != "MAL-2026-0002" {
			t.Fatalf("expected 2 deduplicated findings across fallback queries, got %+v", findings)
		}
	})
}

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
