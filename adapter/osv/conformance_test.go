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
// docs/PURL_CONFORMANCE.md (OSV-1 through OSV-5), and that it records the fallback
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
		res, err := a.Evaluate(context.Background(), adapter.EvaluationRequest{
			ProviderRunID:         "run-conformance",
			Artifact:              adapter.ArtifactInput{PURL: tc.purl},
			RequestedCapabilities: []adapter.Capability{tc.cap},
		})
		if err != nil {
			t.Fatalf("%s: Evaluate failed: %v", tc.id, err)
		}
		findings := res.Report.Capabilities[tc.cap].Checks[tc.chk].Findings
		if len(findings) != 1 || findings[0].ID != tc.wantFinding {
			t.Fatalf("%s: findings = %+v, want [%s]", tc.id, findings, tc.wantFinding)
		}
		meta := res.Report.ResponseMetadata
		if meta[adapter.RespMetaKeyFallbackEcosystem] != tc.wantEco || meta[adapter.RespMetaKeyFallbackPackageName] != tc.wantPkg {
			t.Fatalf("%s: fallback provenance = (%v, %v), want (%s, %s)", tc.id, meta[adapter.RespMetaKeyFallbackEcosystem], meta[adapter.RespMetaKeyFallbackPackageName], tc.wantEco, tc.wantPkg)
		}
		if tried, _ := meta[adapter.RespMetaKeyFallbackQueries].([]string); !slices.Equal(tried, tc.wantTried) {
			t.Fatalf("%s: fallbackQueries = %v, want %v", tc.id, tried, tc.wantTried)
		}
	}

	// Verify OSV-4 fail-closed behavior when an Alpine PURL omits ?distro= (#96).
	var ae *adapter.AdapterError
	if _, err := a.Evaluate(context.Background(), adapter.EvaluationRequest{
		Artifact:              adapter.ArtifactInput{PURL: "pkg:apk/alpine/openssl@1.1.1k-r0"},
		RequestedCapabilities: []adapter.Capability{adapter.CapabilityVulnerabilities},
	}); !errors.As(err, &ae) || ae.Code != adapter.ErrUnsupportedInput || ae.Retryable {
		t.Fatalf("expected non-retryable ErrUnsupportedInput on Alpine PURL without ?distro=, got %v", err)
	}

	// Verify fallback query completeness: advisories across both casing variants are unioned and deduplicated (#96).
	dualRes, err := a.Evaluate(context.Background(), adapter.EvaluationRequest{
		Artifact:              adapter.ArtifactInput{PURL: "pkg:vscode-extension/DualCase/Ext@1.0.0"},
		RequestedCapabilities: []adapter.Capability{adapter.CapabilityThreats},
	})
	if err != nil {
		t.Fatalf("DualCase Evaluate failed: %v", err)
	}
	dualFindings := dualRes.Report.Capabilities[adapter.CapabilityThreats].Checks[adapter.CheckMalware].Findings
	if len(dualFindings) != 2 || dualFindings[0].ID != "MAL-2026-0001" || dualFindings[1].ID != "MAL-2026-0002" {
		t.Fatalf("expected 2 deduplicated findings across fallback queries, got %+v", dualFindings)
	}
}
