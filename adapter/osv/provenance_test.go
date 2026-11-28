// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package osv

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/eclipse-scintx/scintx/adapter"
)

// TestCleanReportProvenance verifies two things on a report with no findings.
// The recorded endpoint must not contain the base URL credentials. The report
// must list every fallback query that was sent, so a clean result still shows
// which names were checked (#98).
func TestCleanReportProvenance(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	// Put credentials in the base URL, as a private mirror might.
	baseURL := strings.Replace(srv.URL, "http://", "http://user:secret@", 1)
	a := NewAdapter(Config{BaseURL: baseURL}, srv.Client())

	res, err := a.Evaluate(context.Background(), adapter.EvaluationRequest{
		ProviderRunID:         "run-1",
		Artifact:              adapter.ArtifactInput{PURL: "pkg:vscode-extension/Acme/Theme-Pro@1.0.2?repository_url=https://open-vsx.org"},
		RequestedCapabilities: []adapter.Capability{adapter.CapabilityThreats},
	})
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}
	meta := res.Report.ResponseMetadata
	if got := meta[adapter.RespMetaKeyEndpoint]; got != srv.URL {
		t.Fatalf("endpoint = %v, want %q without credentials", got, srv.URL)
	}
	wantTried := []string{
		"VSCode:https://open-vsx.org/Acme.Theme-Pro",
		"VSCode:https://open-vsx.org/acme.theme-pro",
	}
	if tried, _ := meta[adapter.RespMetaKeyFallbackQueries].([]string); !slices.Equal(tried, wantTried) {
		t.Fatalf("fallbackQueries = %v, want %v", meta[adapter.RespMetaKeyFallbackQueries], wantTried)
	}
	// No fallback matched, so no matching ecosystem is recorded.
	if _, ok := meta[adapter.RespMetaKeyFallbackEcosystem]; ok {
		t.Fatalf("unexpected fallbackEcosystem on a clean report: %+v", meta)
	}
}

// TestSeverityPackagePrecedenceAndSourcePreservation verifies that multi-package
// OSV advisories select the severity of the queried package rather than an
// earlier unrelated package entry, pick the highest rating when multiple scores
// apply, and preserve both top-level and package-level severity entries (#98).
func TestSeverityPackagePrecedenceAndSourcePreservation(t *testing.T) {
	v := Vulnerability{
		ID:      "GHSA-multi-pkg",
		Summary: "Multi-package advisory",
		Severity: []SeverityEntry{
			{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"}, // 3.7 Low
		},
		Affected: []AffectedEntry{
			{
				Package:           &PackageQuery{Ecosystem: "npm", Name: "other-pkg", PURL: "pkg:npm/other-pkg"},
				EcosystemSpecific: map[string]any{adapter.MetaKeySeverity: "CRITICAL"},
				Severity:          []SeverityEntry{{Type: "CVSS_V3", Score: "9.8"}},
			},
			{
				Package:           &PackageQuery{Ecosystem: "npm", Name: "target-pkg", PURL: "pkg:npm/target-pkg"},
				EcosystemSpecific: map[string]any{adapter.MetaKeySeverity: "MODERATE"},
				Severity: []SeverityEntry{
					{Type: "CVSS_V3", Score: "5.3"},
					{Type: "CVSS_V4", Score: "CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}, // 7.7 High
				},
			},
		},
	}

	f := normalizeFinding(v, "pkg:npm/target-pkg@1.0.0", false)
	// Must ignore other-pkg's CRITICAL rating and select target-pkg's highest rating (High from CVSS v4).
	if f.Severity != adapter.SeverityHigh {
		t.Fatalf("normalizeFinding Severity = %q, want %q", f.Severity, adapter.SeverityHigh)
	}
	sevEntries, ok := f.Metadata[adapter.MetaKeySeverity].([]SeverityEntry)
	if !ok || len(sevEntries) != 3 {
		t.Fatalf("expected top-level + matched package severity entries (3 total), got %+v", f.Metadata[adapter.MetaKeySeverity])
	}
}
