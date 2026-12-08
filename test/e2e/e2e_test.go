// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

// Package e2e verifies the Eclipse SCINTX gateway workflow:
// startup, liveness/readiness probes, valid artifact submission, status
// retrieval across persistent SQLite restarts, and validation failure.
package e2e

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"testing"

	"github.com/eclipse-scintx/scintx/adapter/ossindex"
	"github.com/eclipse-scintx/scintx/adapter/osv"
	"github.com/eclipse-scintx/scintx/api"
	"github.com/eclipse-scintx/scintx/internal/config"
)

// postJSON posts a JSON body to the gateway. The caller closes the body.
func postJSON(t *testing.T, g *testGateway, path, body string) *http.Response {
	t.Helper()
	resp, err := http.Post(g.url(path), "application/json", bytes.NewReader([]byte(body)))
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestGatewayE2E(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/query" {
			_, _ = w.Write([]byte(`{"vulns":[{"id":"GHSA-35jh-r3h4-6jhm","aliases":["CVE-2021-23337"],"summary":"Command Injection in lodash","database_specific":{"severity":"HIGH"}}]}`))
			return
		}
		_, _ = w.Write([]byte(`[{"coordinates":"pkg:npm/lodash@4.17.20","vulnerabilities":[{"id":"sonatype-2021-0001","title":"Command Injection","cvssScore":7.4,"cve":"CVE-2021-23337"}]}]`))
	}))
	defer upstream.Close()
	osvAd := osv.NewAdapter(osv.Config{BaseURL: upstream.URL}, upstream.Client())
	ossAd := ossindex.NewAdapter(ossindex.Config{BaseURL: upstream.URL, Token: "e2e-pat"}, upstream.Client())

	cfg := config.Default()
	dsn := "file:" + filepath.ToSlash(filepath.Join(t.TempDir(), "e2e.db"))
	first := startGateway(t, cfg, dsn, osvAd, ossAd)

	t.Run("liveness and readiness probes answer 200", func(t *testing.T) {
		for _, endpoint := range []string{"/healthz", "/readyz"} {
			resp, err := http.Get(first.url(endpoint))
			if err != nil {
				t.Fatalf("GET %s: %v", endpoint, err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("GET %s status=%d, want 200", endpoint, resp.StatusCode)
			}
		}
	})

	var created api.Submission
	t.Run("a valid artifact is accepted", func(t *testing.T) {
		resp := postJSON(t, first, submissionsPath, `{"artifact":{"purl":"pkg:npm/lodash@4.17.20"}}`)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("POST %s status=%d, want 202", submissionsPath, resp.StatusCode)
		}
		if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
			t.Fatal(err)
		}
	})
	first.orch.Wait()

	// Restart the gateway on the same persistent SQLite database.
	first.stop()
	second := startGateway(t, cfg, dsn, osvAd, ossAd)

	t.Run("completed status and provider reports survive a restart", func(t *testing.T) {
		resp, err := http.Get(second.url(submissionsPath + "/" + created.ID))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var polled api.Submission
		if err := json.NewDecoder(resp.Body).Decode(&polled); err != nil {
			t.Fatal(err)
		}
		if polled.Status != api.SubmissionCompleted || polled.Reason != api.ReasonAllProvidersCompleted || len(polled.Reports) != 2 {
			t.Fatalf("status=%q reason=%q reports=%d, want completed with 2 reports", polled.Status, polled.Reason, len(polled.Reports))
		}
		osvRep := polled.Reports[0]
		osvFinding := osvRep.Capabilities[api.CapabilityVulnerabilities].Checks[api.CheckKnownVulnerabilities].Findings[0]
		if osvRep.Provider != osv.AdapterSlug || osvRep.ProviderRunID != created.ID+"-osv-1" ||
			osvFinding.Severity != api.SeverityHigh || !slices.Equal(osvFinding.Identifiers, []string{"GHSA-35jh-r3h4-6jhm", "CVE-2021-23337"}) {
			t.Fatalf("unexpected OSV report after restart: %+v", osvRep)
		}
		ossRep := polled.Reports[1]
		ossFinding := ossRep.Capabilities[api.CapabilityVulnerabilities].Checks[api.CheckKnownVulnerabilities].Findings[0]
		if ossRep.Provider != ossindex.AdapterSlug || ossRep.ProviderRunID != created.ID+"-ossindex-1" ||
			ossFinding.Severity != api.SeverityHigh || !slices.Equal(ossFinding.Identifiers, []string{"sonatype-2021-0001", "CVE-2021-23337"}) {
			t.Fatalf("unexpected OSS Index report after restart: %+v", ossRep)
		}
		if polled.PolicyReport == nil || polled.PolicyReport.PolicyVerdict != api.VerdictSatisfied ||
			len(polled.PolicyReport.Annotations) != 1 || polled.PolicyReport.Annotations[0].ID != "needs-review" ||
			len(polled.PolicyReport.Annotations[0].Matches) != 2 {
			t.Fatalf("unexpected policy report after restart: %+v", polled.PolicyReport)
		}
	})

	t.Run("an invalid PURL is refused with 422", func(t *testing.T) {
		resp := postJSON(t, second, submissionsPath, `{"artifact":{"purl":"invalid-purl"}}`)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusUnprocessableEntity {
			t.Fatalf("expected 422 on invalid purl, got %d", resp.StatusCode)
		}
	})
}
