// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package ossindex

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/eclipse-scintx/scintx/adapter"
)

// TestOSSIndexPURLConformanceMatrix verifies how the OSS Index adapter handles
// each entry documented in docs/CONFORMANCE.md (OSSI-1 through OSSI-4)
// (#96, #98).
//
// The stub server below copies what the live Sonatype Guide API did when it
// was checked on 2026-11-28:
//   - A coordinate with '?qualifiers' or '#subpath' matches nothing.
//   - A Composer version matches only as Packagist lists it. For
//     laravel/framework that is "v8.0.0", with the 'v'.
//   - A Go version matches with or without the 'v'.
func TestOSSIndexPURLConformanceMatrix(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req ComponentReportRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		coord := ""
		if len(req.Coordinates) > 0 {
			coord = req.Coordinates[0]
		}
		w.Header().Set("Content-Type", "application/json")
		switch coord {
		case "pkg:maven/org.apache.commons/commons-text@1.9":
			_, _ = w.Write([]byte(`[{"coordinates":"pkg:maven/org.apache.commons/commons-text@1.9","vulnerabilities":[{"id":"CVE-2022-42889","cvssScore":9.8}]}]`))
		case "pkg:golang/golang.org/x/text@v0.3.7", "pkg:golang/golang.org/x/text@0.3.7":
			_, _ = w.Write([]byte(`[{"coordinates":"pkg:golang/golang.org/x/text@v0.3.7","vulnerabilities":[{"id":"CVE-2022-32149","cvssScore":7.5}]}]`))
		case "pkg:composer/laravel/framework@v8.0.0":
			_, _ = w.Write([]byte(`[{"coordinates":"pkg:composer/laravel/framework@v8.0.0","vulnerabilities":[{"id":"CVE-2021-21263","cvssScore":7.5}]}]`))
		case "pkg:golang/github.com/syncthing/syncthing@v1.6.1":
			_, _ = w.Write([]byte(`[{"coordinates":"pkg:golang/github.com/syncthing/syncthing@v1.6.1","vulnerabilities":[{"id":"CVE-2021-21404","cvssScore":7.5}]}]`))
		case "pkg:cargo/openssl-src@111.15.0%2B1.1.1k":
			_, _ = w.Write([]byte(`[{"coordinates":"pkg:cargo/openssl-src@111.15.0%2B1.1.1k","vulnerabilities":[{"id":"CVE-2021-3711","cvssScore":9.8}]}]`))
		case "pkg:pypi/ruamel.yaml@0.16.0":
			// OSSI-4: only the name with its dot matches. "ruamel-yaml",
			// the canonical PURL name, falls to the default case below.
			_, _ = w.Write([]byte(`[{"coordinates":"pkg:pypi/ruamel.yaml@0.16.0","vulnerabilities":[{"id":"CVE-2026-0001","cvssScore":5.0}]}]`))
		case "pkg:cargo/v8@v8":
			_, _ = w.Write([]byte(`[{"coordinates":"pkg:cargo/v8@v8","vulnerabilities":[{"id":"SONATYPE-V8","cvssScore":5.0}]}]`))
		default:
			// Everything else, including "laravel/framework@8.0.0",
			// unstripped "+incompatible" Go versions, and any coordinate with
			// qualifiers, matches nothing.
			_, _ = w.Write([]byte(`[{"coordinates":"` + coord + `","vulnerabilities":[]}]`))
		}
	}))
	defer srv.Close()

	a := NewAdapter(Config{BaseURL: srv.URL, Token: "pat"}, srv.Client())

	for _, tc := range []struct {
		id        string
		purl      string
		wantCoord string
		// wantFinding is the expected finding ID, or "" when none is expected.
		wantFinding string
	}{
		{
			id:          "OSSI-1 (remove safe ?qualifiers and #subpath)",
			purl:        "pkg:maven/org.apache.commons/commons-text@1.9?type=jar#subpath",
			wantCoord:   "pkg:maven/org.apache.commons/commons-text@1.9",
			wantFinding: "CVE-2022-42889",
		},
		{
			id:          "OSSI-2 (Composer version keeps its 'v', as Packagist lists it)",
			purl:        "pkg:composer/laravel/framework@v8.0.0",
			wantCoord:   "pkg:composer/laravel/framework@v8.0.0",
			wantFinding: "CVE-2021-21263",
		},
		{
			id:          "Go version is sent unchanged (the API accepts it with or without 'v')",
			purl:        "pkg:golang/golang.org/x/text@v0.3.7",
			wantCoord:   "pkg:golang/golang.org/x/text@v0.3.7",
			wantFinding: "CVE-2022-32149",
		},
		{
			id:          "OSSI-3 (strip Go +incompatible suffix so Git-tag version matches)",
			purl:        "pkg:golang/github.com/syncthing/syncthing@v1.6.1+incompatible",
			wantCoord:   "pkg:golang/github.com/syncthing/syncthing@v1.6.1",
			wantFinding: "CVE-2021-21404",
		},
		{
			id:          "Cargo %2B build version is preserved in canonical form",
			purl:        "pkg:cargo/openssl-src@111.15.0+1.1.1k",
			wantCoord:   "pkg:cargo/openssl-src@111.15.0%2B1.1.1k",
			wantFinding: "CVE-2021-3711",
		},
		{
			id:          "OSSI-4 (PyPI name keeps the dot the client sent, lowercased)",
			purl:        "pkg:pypi/Ruamel.YAML@0.16.0",
			wantCoord:   "pkg:pypi/ruamel.yaml@0.16.0",
			wantFinding: "CVE-2026-0001",
		},
		{
			id:        "OSSI-4 (underscore is folded to a dash, as OSS Index echoes it)",
			purl:      "pkg:pypi/Jupyter_Server@1.0.0",
			wantCoord: "pkg:pypi/jupyter-server@1.0.0",
		},
		{
			id:        "OSSI-4 limit (a client that sends the dash form cannot match the dotted name)",
			purl:      "pkg:pypi/ruamel-yaml@0.16.0",
			wantCoord: "pkg:pypi/ruamel-yaml@0.16.0",
		},
		{
			id:          "Cargo @v8 version is sent unchanged",
			purl:        "pkg:cargo/v8@v8",
			wantCoord:   "pkg:cargo/v8@v8",
			wantFinding: "SONATYPE-V8",
		},
	} {
		res, err := a.Evaluate(context.Background(), adapter.EvaluationRequest{
			ProviderRunID:         "run-conformance",
			Artifact:              adapter.ArtifactInput{PURL: tc.purl},
			RequestedCapabilities: []adapter.Capability{adapter.CapabilityVulnerabilities},
		})
		if err != nil {
			t.Fatalf("%s: Evaluate failed: %v", tc.id, err)
		}
		findings := res.Report.Capabilities[adapter.CapabilityVulnerabilities].Checks[adapter.CheckKnownVulnerabilities].Findings
		if tc.wantFinding == "" && len(findings) != 0 {
			t.Fatalf("%s: findings = %+v, want none", tc.id, findings)
		}
		if tc.wantFinding != "" && (len(findings) != 1 || findings[0].ID != tc.wantFinding) {
			t.Fatalf("%s: findings = %+v, want [%s]", tc.id, findings, tc.wantFinding)
		}
		if gotCoord := res.Report.ResponseMetadata[adapter.RespMetaKeyQueriedCoordinate]; gotCoord != tc.wantCoord {
			t.Fatalf("%s: queriedCoordinate = %v, want %s", tc.id, gotCoord, tc.wantCoord)
		}
	}
}
