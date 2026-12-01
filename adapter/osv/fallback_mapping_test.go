// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package osv

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/eclipse-scintx/scintx/adapter"
)

// TestOpenVSXAndGolangFallbackMapping verifies PURL, ecosystem, and version
// mapping for pkg:vscode-extension (defaulting to "VSCode" and mapping
// "?repository_url=https://open-vsx.org" to "VSCode:https://open-vsx.org") and
// mixed-case Go modules (#96).
func TestOpenVSXAndGolangFallbackMapping(t *testing.T) {
	const openVSXEcosystem = "VSCode:https://open-vsx.org"
	// The fake OSV answers a PURL query with nothing, as OSV does for these
	// packages. It knows one record for each of these ecosystem+name+version
	// queries.
	records := []struct{ ecosystem, name, version, record string }{
		{openVSXEcosystem, "acme.theme-pro", "1.0.2", `{"id":"MAL-2026-9999","summary":"Malicious Open VSX extension"}`},
		{vscodeEcosystem, "cline.agent", "3.1.3", `{"id":"MAL-2025-191157","summary":"Malicious VSCode extension"}`},
		{goOSVEcosystem, "github.com/Masterminds/vcs", "1.13.0", `{"id":"GO-2022-0414","summary":"Command injection in vcs"}`},
		{"Alpine:v3.14", "openssl", "1.1.1k-r0", `{"id":"ALPINE-CVE-2021-3711","summary":"OpenSSL SM2 buffer overflow"}`},
	}
	var queries []QueryRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q QueryRequest
		_ = json.NewDecoder(r.Body).Decode(&q)
		queries = append(queries, q)
		for _, known := range records {
			if q.Package != nil && q.Package.PURL == "" && q.Package.Ecosystem == known.ecosystem &&
				q.Package.Name == known.name && q.Version == known.version {
				_, _ = w.Write([]byte(`{"vulns":[` + known.record + `]}`))
				return
			}
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	a := NewAdapter(Config{BaseURL: srv.URL}, srv.Client())
	evaluate := func(purl string, capability adapter.Capability) (*adapter.EvaluationResult, error) {
		queries = nil
		return a.Evaluate(context.Background(), adapter.EvaluationRequest{
			Artifact:              adapter.ArtifactInput{PURL: purl},
			RequestedCapabilities: []adapter.Capability{capability},
		})
	}
	malware := func(res *adapter.EvaluationResult) []adapter.Finding {
		return res.Report.Capabilities[adapter.CapabilityThreats].Checks[adapter.CheckMalware].Findings
	}

	for _, purl := range []string{
		"pkg:vscode-extension/acme/theme-pro@1.0.2?repository_url=https://open-vsx.org",
		"pkg:vscode-extension/Acme/Theme-Pro@1.0.2?repository_url=https://open-vsx.org/",
		"pkg:vscode-extension/acme/theme-pro@1.0.2?repository_url=https%3A%2F%2Fopen-vsx.org",
	} {
		t.Run("Open VSX repository_url maps to the Open VSX ecosystem: "+purl, func(t *testing.T) {
			res, err := evaluate(purl, adapter.CapabilityThreats)
			if err != nil || len(queries) < 1 || len(malware(res)) != 1 ||
				res.Report.ResponseMetadata[adapter.RespMetaKeyFallbackEcosystem] != openVSXEcosystem {
				t.Fatalf("err=%v queries=%d meta=%+v", err, len(queries), res.Report.ResponseMetadata)
			}
		})
	}

	t.Run("no repository_url defaults to the Marketplace ecosystem", func(t *testing.T) {
		res, err := evaluate("pkg:vscode-extension/acme/theme-pro@1.0.2", adapter.CapabilityThreats)
		// A VS Code PURL is sent as one ecosystem+name+version query, with
		// no package.purl query before it.
		if err != nil || len(queries) != 1 || queries[0].Package.PURL != "" || queries[0].Package.Ecosystem != vscodeEcosystem || len(malware(res)) != 0 {
			t.Fatalf("expected one query for ecosystem %q, got queries=%+v err=%v", vscodeEcosystem, queries, err)
		}
	})

	for _, tc := range []struct {
		name string
		purl string
		cap  adapter.Capability
		chk  adapter.Check
	}{
		{"VSCode", "pkg:vscode-extension/cline/agent@3.1.3", adapter.CapabilityThreats, adapter.CheckMalware},
		{"mixed-case Go module", "pkg:golang/github.com/Masterminds/vcs@v1.13.0", adapter.CapabilityVulnerabilities, adapter.CheckKnownVulnerabilities},
		{"Alpine release", "pkg:alpine/openssl@1.1.1k-r0?distro=3.14", adapter.CapabilityVulnerabilities, adapter.CheckKnownVulnerabilities},
	} {
		t.Run("fallback query finds the record: "+tc.name, func(t *testing.T) {
			res, err := evaluate(tc.purl, tc.cap)
			if err != nil || len(res.Report.Capabilities[tc.cap].Checks[tc.chk].Findings) != 1 {
				t.Fatalf("%s: expected 1 fallback finding, err=%v", tc.purl, err)
			}
		})
	}
}
