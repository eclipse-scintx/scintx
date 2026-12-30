// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

// Package e2e verifies the Eclipse SCINTX gateway workflow:
// startup, liveness/readiness probes, artifact submission, provider dispatch,
// status transitions, normalized results, policy decisions, and validation
// failure.
package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/eclipse-scintx/scintx/adapter"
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
	upstream := httptest.NewServer(NewFixtureHandler())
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

	t.Run("both provider availability probes succeed", func(t *testing.T) {
		if st := osvAd.CheckAvailability(context.Background()); !st.Available {
			t.Fatalf("expected OSV availability probe to succeed: %+v", st)
		}
		if st := ossAd.CheckAvailability(context.Background()); !st.Available {
			t.Fatalf("expected OSS Index availability probe to succeed: %+v", st)
		}
	})

	var created api.Submission
	t.Run("a valid artifact is accepted and pins the active policy", func(t *testing.T) {
		resp := postJSON(t, first, submissionsPath, `{"artifact":{"purl":"pkg:npm/lodash@4.17.20"}}`)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("POST %s status=%d, want 202", submissionsPath, resp.StatusCode)
		}
		if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
			t.Fatal(err)
		}
		if created.Policy == nil || created.Policy.ID != "baseline-security" || created.Policy.Version != "1.0.0" {
			t.Fatalf("expected pinned baseline-security@1.0.0 policy, got %+v", created.Policy)
		}
	})
	first.orch.Wait()

	// Restart the gateway on the same persistent SQLite database.
	first.stop()
	second := startGateway(t, cfg, dsn, osvAd, ossAd)

	t.Run("completed status, provider reports, aggregate report, and policy decision survive a restart", func(t *testing.T) {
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
		if polled.PolicyVerdict != api.VerdictSatisfied || polled.EvidenceStatus != api.EvidenceComplete ||
			polled.ProviderSummary == nil || polled.ProviderSummary.Selected != 2 || polled.ProviderSummary.Completed != 2 {
			t.Fatalf("unexpected top-level summary fields: verdict=%q evidence=%q providers=%+v", polled.PolicyVerdict, polled.EvidenceStatus, polled.ProviderSummary)
		}
		osvRep := polled.Reports[0]
		osvFinding := osvRep.Capabilities[api.CapabilityVulnerabilities].Checks[api.CheckKnownVulnerabilities].Findings[0]
		if osvRep.Provider != osv.AdapterSlug || osvRep.ProviderRunID != created.ID+"-osv-1" ||
			osvFinding.Severity != api.SeverityHigh || !slices.Equal(osvFinding.Identifiers, []string{"GHSA-35jh-r3h4-6jhm", "CVE-2021-23337"}) ||
			osvFinding.Metadata[adapter.MetaKeyPublished] != "2021-05-06T16:05:51Z" ||
			osvRep.ResponseMetadata[adapter.RespMetaKeyQueryPURL] != lodashPURL {
			t.Fatalf("unexpected OSV report after restart: %+v", osvRep)
		}
		ossRep := polled.Reports[1]
		ossFinding := ossRep.Capabilities[api.CapabilityVulnerabilities].Checks[api.CheckKnownVulnerabilities].Findings[0]
		if ossRep.Provider != ossindex.AdapterSlug || ossRep.ProviderRunID != created.ID+"-ossindex-1" ||
			ossFinding.ID != "CVE-2021-23337" || ossFinding.Severity != api.SeverityHigh ||
			!slices.Equal(ossFinding.Identifiers, []string{"CVE-2021-23337"}) ||
			ossFinding.Metadata[adapter.MetaKeyCWE] != "CWE-77" ||
			ossFinding.Metadata[adapter.MetaKeyComponentCoordinates] != lodashPURL ||
			ossRep.ResponseMetadata[adapter.RespMetaKeyQueriedCoordinate] != lodashPURL {
			t.Fatalf("unexpected OSS Index report after restart: %+v", ossRep)
		}
		if polled.PolicyReport == nil || polled.PolicyReport.PolicyVerdict != api.VerdictSatisfied ||
			len(polled.PolicyReport.Annotations) != 1 || polled.PolicyReport.Annotations[0].ID != "needs-review" ||
			len(polled.PolicyReport.Annotations[0].Matches) != 2 {
			t.Fatalf("unexpected policy report after restart: %+v", polled.PolicyReport)
		}

		polResp, err := http.Get(second.url(submissionsPath + "/" + created.ID + "/policy-report"))
		if err != nil {
			t.Fatal(err)
		}
		defer polResp.Body.Close()
		if polResp.StatusCode != http.StatusOK {
			t.Fatalf("GET /policy-report status=%d, want 200", polResp.StatusCode)
		}
		var polReport api.PolicyReport
		if err := json.NewDecoder(polResp.Body).Decode(&polReport); err != nil {
			t.Fatal(err)
		}
		if polReport.ID != polled.PolicyReport.ID || polReport.PolicyVerdict != api.VerdictSatisfied {
			t.Fatalf("unexpected GET /policy-report: %+v", polReport)
		}

		aggResp, err := http.Get(second.url(submissionsPath + "/" + created.ID + "/aggregate-report"))
		if err != nil {
			t.Fatal(err)
		}
		defer aggResp.Body.Close()
		if aggResp.StatusCode != http.StatusOK {
			t.Fatalf("GET /aggregate-report status=%d, want 200", aggResp.StatusCode)
		}
		var aggReport api.AggregateReport
		if err := json.NewDecoder(aggResp.Body).Decode(&aggReport); err != nil {
			t.Fatal(err)
		}
		if aggReport.Submission.ID != created.ID || len(aggReport.ProviderRuns) != 2 || len(aggReport.ProviderReports) != 2 {
			t.Fatalf("unexpected GET /aggregate-report: %+v", aggReport)
		}
	})

	t.Run("a critical vulnerability produces a violated policy decision with rule and evidence", func(t *testing.T) {
		resp := postJSON(t, second, submissionsPath, `{"artifact":{"purl":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}}`)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("POST %s status=%d, want 202", submissionsPath, resp.StatusCode)
		}
		var sub api.Submission
		if err := json.NewDecoder(resp.Body).Decode(&sub); err != nil {
			t.Fatal(err)
		}
		second.orch.Wait()

		polResp, err := http.Get(second.url(submissionsPath + "/" + sub.ID + "/policy-report"))
		if err != nil {
			t.Fatal(err)
		}
		defer polResp.Body.Close()
		var polReport api.PolicyReport
		if err := json.NewDecoder(polResp.Body).Decode(&polReport); err != nil {
			t.Fatal(err)
		}
		if polReport.PolicyVerdict != api.VerdictViolated || polReport.EvidenceStatus != api.EvidenceComplete ||
			len(polReport.Violations) != 1 || polReport.Violations[0].ID != "critical-vulnerability" ||
			len(polReport.Violations[0].Matches) != 2 {
			t.Fatalf("expected critical-vulnerability violation with 2 provider matches, got %+v", polReport)
		}
	})

	t.Run("an OSV-only ecosystem with a malware advisory violates known-malware while OSS Index is recorded as ineligible", func(t *testing.T) {
		resp := postJSON(t, second, submissionsPath, `{"artifact":{"purl":"`+vscodeExtensionPURL+`"}}`)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("POST %s status=%d, want 202", submissionsPath, resp.StatusCode)
		}
		var sub api.Submission
		if err := json.NewDecoder(resp.Body).Decode(&sub); err != nil {
			t.Fatal(err)
		}
		second.orch.Wait()

		polledResp, err := http.Get(second.url(submissionsPath + "/" + sub.ID))
		if err != nil {
			t.Fatal(err)
		}
		defer polledResp.Body.Close()
		var polled api.Submission
		if err := json.NewDecoder(polledResp.Body).Decode(&polled); err != nil {
			t.Fatal(err)
		}
		if polled.Status != api.SubmissionCompleted || polled.PolicyVerdict != api.VerdictViolated ||
			polled.EvidenceStatus != api.EvidenceComplete || len(polled.Reports) != 1 {
			t.Fatalf("expected completed/violated/complete with 1 OSV report, got %+v", polled)
		}
		osvRep := polled.Reports[0]
		malwareCheck := osvRep.Capabilities[api.CapabilityThreats].Checks[api.CheckMalware]
		if osvRep.Provider != osv.AdapterSlug || len(malwareCheck.Findings) != 1 ||
			malwareCheck.Findings[0].ID != "MAL-2025-191158" ||
			malwareCheck.Findings[0].Type != api.FindingTypeMalware ||
			malwareCheck.Findings[0].Severity != api.SeverityCritical ||
			osvRep.ResponseMetadata[adapter.RespMetaKeyFallbackEcosystem] != "VSCode:https://open-vsx.org" ||
			osvRep.ResponseMetadata[adapter.RespMetaKeyFallbackPackageName] != "CodeInKlingon.git-worktree-menu" {
			t.Fatalf("unexpected OSV malware report: %+v", osvRep)
		}
		if polled.AggregateReport == nil || len(polled.AggregateReport.Providers) != 2 ||
			!polled.AggregateReport.Providers[0].Selected ||
			polled.AggregateReport.Providers[1].Eligible ||
			!slices.Equal(polled.AggregateReport.Providers[1].Reasons, []string{"unsupported_ecosystem"}) {
			t.Fatalf("unexpected provider selections on vscode-extension: %+v", polled.AggregateReport)
		}
		if polled.PolicyReport == nil || len(polled.PolicyReport.Violations) != 1 ||
			polled.PolicyReport.Violations[0].ID != "known-malware" {
			t.Fatalf("expected known-malware policy violation, got %+v", polled.PolicyReport)
		}
	})

	t.Run("an unsupported digest artifact fails closed with an undetermined policy decision", func(t *testing.T) {
		resp := postJSON(t, second, submissionsPath, `{"artifact":{"digest":{"algorithm":"sha256","value":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}}}`)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("POST %s status=%d, want 202", submissionsPath, resp.StatusCode)
		}
		var sub api.Submission
		if err := json.NewDecoder(resp.Body).Decode(&sub); err != nil {
			t.Fatal(err)
		}
		second.orch.Wait()

		polledResp, err := http.Get(second.url(submissionsPath + "/" + sub.ID))
		if err != nil {
			t.Fatal(err)
		}
		defer polledResp.Body.Close()
		var polled api.Submission
		if err := json.NewDecoder(polledResp.Body).Decode(&polled); err != nil {
			t.Fatal(err)
		}
		if polled.Status != api.SubmissionFailed || polled.Reason != api.ReasonUnsupportedArtifact ||
			polled.PolicyVerdict != api.VerdictUndetermined || polled.EvidenceStatus != api.EvidenceUnavailable {
			t.Fatalf("expected failed/unsupported_artifact/undetermined/unavailable, got %+v", polled)
		}
		if polled.PolicyReport == nil || !slices.Equal(polled.PolicyReport.UnresolvedRules, []string{"critical-vulnerability", "known-malware", "needs-review"}) {
			t.Fatalf("unexpected policy report on unsupported artifact: %+v", polled.PolicyReport)
		}
	})

	t.Run("a clean artifact produces a satisfied policy decision with no annotations or violations", func(t *testing.T) {
		resp := postJSON(t, second, submissionsPath, `{"artifact":{"purl":"pkg:npm/lodash@4.18.0"}}`)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("POST %s status=%d, want 202", submissionsPath, resp.StatusCode)
		}
		var sub api.Submission
		if err := json.NewDecoder(resp.Body).Decode(&sub); err != nil {
			t.Fatal(err)
		}
		second.orch.Wait()

		polResp, err := http.Get(second.url(submissionsPath + "/" + sub.ID + "/policy-report"))
		if err != nil {
			t.Fatal(err)
		}
		defer polResp.Body.Close()
		var polReport api.PolicyReport
		if err := json.NewDecoder(polResp.Body).Decode(&polReport); err != nil {
			t.Fatal(err)
		}
		if polReport.PolicyVerdict != api.VerdictSatisfied || polReport.EvidenceStatus != api.EvidenceComplete ||
			len(polReport.Violations) != 0 || len(polReport.Annotations) != 0 {
			t.Fatalf("expected clean satisfied policy report, got %+v", polReport)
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

func TestFixtureHandlerRejectsRequestsTheAdaptersNeverSend(t *testing.T) {
	upstream := httptest.NewServer(NewFixtureHandler())
	defer upstream.Close()

	for _, tc := range []struct {
		name, method, path string
	}{
		{"unknown route", http.MethodGet, "/no/such/route"},
		{"misspelled route", http.MethodPost, "/v1/queryy"},
		{"wrong method", http.MethodGet, "/v1/query"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(tc.method, upstream.URL+tc.path, strings.NewReader(`{"package":{"purl":"`+lodashPURL+`"}}`))
			if err != nil {
				t.Fatal(err)
			}
			resp, err := upstream.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusMethodNotAllowed {
				t.Fatalf("%s %s status=%d, want 404 or 405", tc.method, tc.path, resp.StatusCode)
			}
		})
	}

	t.Run("a PURL that only contains a vulnerable name is clean", func(t *testing.T) {
		resp, err := http.Post(upstream.URL+"/v1/query", "application/json", strings.NewReader(`{"package":{"purl":"pkg:npm/not-lodash@4.17.20"}}`))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		if string(body) != osvNoVulnsJSON {
			t.Fatalf("POST /v1/query for a lookalike PURL returned %s, want %s", body, osvNoVulnsJSON)
		}
	})

	t.Run("GET /v1/vulns/{id} serves recorded advisories and returns 404 for unknown IDs", func(t *testing.T) {
		resp, err := http.Get(upstream.URL + "/v1/vulns/GHSA-35jh-r3h4-6jhm")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /v1/vulns/GHSA-35jh-r3h4-6jhm status=%d, want 200", resp.StatusCode)
		}

		missing, err := http.Get(upstream.URL + "/v1/vulns/NO-SUCH-ADVISORY")
		if err != nil {
			t.Fatal(err)
		}
		missing.Body.Close()
		if missing.StatusCode != http.StatusNotFound {
			t.Fatalf("GET /v1/vulns/NO-SUCH-ADVISORY status=%d, want 404", missing.StatusCode)
		}
	})

	t.Run("OSS Index endpoints reject malformed Authorization headers with 401", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodPost, upstream.URL+"/api/v3/component-report", strings.NewReader(`{"coordinates":["`+lodashPURL+`"]}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer not-basic-auth")
		resp, err := upstream.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("POST /api/v3/component-report with invalid auth status=%d, want 401", resp.StatusCode)
		}
	})
}

func TestServeFixturesServesUntilCanceled(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- ServeFixtures(ctx, ln) }()

	resp, err := http.Get("http://" + ln.Addr().String() + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /healthz status=%d, want 200", resp.StatusCode)
	}

	cancel()
	if err := <-served; err != nil {
		t.Fatalf("ServeFixtures returned %v after cancel, want nil", err)
	}
}
