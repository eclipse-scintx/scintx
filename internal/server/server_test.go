// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package server

import (
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/eclipse-scintx/scintx/adapter"
	"github.com/eclipse-scintx/scintx/adapter/osv"
	"github.com/eclipse-scintx/scintx/api"
	"github.com/eclipse-scintx/scintx/internal/config"
	"github.com/eclipse-scintx/scintx/internal/gateway"
)

func newTestServer(t *testing.T, adapters ...adapter.ProviderAdapter) (*Server, *gateway.Orchestrator) {
	t.Helper()
	cfg := config.Default()
	dsn := "file:" + filepath.ToSlash(filepath.Join(t.TempDir(), "server-test.db"))
	store, err := gateway.OpenStore(dsn)
	if err != nil {
		t.Fatalf("OpenStore failed: %v", err)
	}
	// A blob store is needed since uploads are stored (see upload_test.go).
	blobs := newTestBlobs(t)
	var orch *gateway.Orchestrator
	if len(adapters) > 0 {
		orch = gateway.NewOrchestratorWithAdapters(cfg, store, blobs, nil, adapters...)
	} else {
		orch = gateway.NewOrchestratorWithExecutor(cfg, store, blobs, succeedingHook)
	}
	t.Cleanup(func() {
		orch.Shutdown()
		_ = store.Close()
	})
	return New(cfg, store, orch), orch
}

func TestHealthAndReadyz(t *testing.T) {
	srv, _ := newTestServer(t)
	handler := srv.Routes()

	for path, want := range map[string]string{
		"/healthz": `{"instanceId":"gateway-001","status":"ok","version":"0.1.0"}`,
		"/readyz":  `{"instanceId":"gateway-001","status":"ready"}`,
	} {
		rec := getPath(handler, path)
		if got := strings.TrimSpace(rec.Body.String()); rec.Code != http.StatusOK || got != want {
			t.Errorf("GET %s returned %d %s, want 200 %s", path, rec.Code, got, want)
		}
	}
}

// getPath sends a GET request for path and returns the recorded response.
func getPath(handler http.Handler, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec
}

func TestSubmissionAndStatus(t *testing.T) {
	srv, orch := newTestServer(t)
	handler := srv.Routes()

	t.Run("invalid purl is a validation failure", func(t *testing.T) {
		rec := postJSON(handler, `{"artifact":{"purl":"not-a-purl"}}`)
		if rec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("expected 422 for invalid purl, got %d: %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("valid purl is accepted and returns normalized provider reports", func(t *testing.T) {
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"vulns":[{"id":"GHSA-35jh-r3h4-6jhm","aliases":["CVE-2021-23337"],"summary":"Command Injection in lodash","database_specific":{"severity":"HIGH"}}]}`))
		}))
		defer upstream.Close()
		osvSrv, osvOrch := newTestServer(t, osv.NewAdapter(osv.Config{BaseURL: upstream.URL}, upstream.Client()))
		osvHandler := osvSrv.Routes()

		rec := postJSON(osvHandler, `{"artifact":{"purl":"pkg:npm/lodash@4.17.20"}}`)
		if rec.Code != http.StatusAccepted {
			t.Fatalf("expected 202 Accepted, got %d: %s", rec.Code, rec.Body.String())
		}
		var created api.Submission
		if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
			t.Fatal(err)
		}
		osvOrch.Wait()

		rec = getPath(osvHandler, "/v1/submissions/"+created.ID)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d", rec.Code)
		}
		var polled api.Submission
		if err := json.Unmarshal(rec.Body.Bytes(), &polled); err != nil {
			t.Fatal(err)
		}
		if polled.Status != api.SubmissionCompleted || polled.Reason != api.ReasonAllProvidersCompleted || len(polled.Reports) != 1 {
			t.Fatalf("expected completed status with reason %q and 1 report, got %+v", api.ReasonAllProvidersCompleted, polled)
		}
		rep := polled.Reports[0]
		if rep.Provider != osv.AdapterSlug || rep.ProviderRunID != created.ID+"-osv-1" || rep.AdapterVersion == "" {
			t.Fatalf("unexpected report provenance: %+v", rep)
		}
		findings := rep.Capabilities[api.CapabilityVulnerabilities].Checks[api.CheckKnownVulnerabilities].Findings
		if len(findings) != 1 || findings[0].ID != "GHSA-35jh-r3h4-6jhm" || findings[0].Severity != api.SeverityHigh ||
			!slices.Equal(findings[0].Identifiers, []string{"GHSA-35jh-r3h4-6jhm", "CVE-2021-23337"}) {
			t.Fatalf("unexpected normalized findings: %+v", findings)
		}
		if polled.PolicyReport == nil || polled.PolicyReport.PolicyVerdict != api.VerdictSatisfied ||
			len(polled.PolicyReport.Annotations) != 1 || polled.PolicyReport.Annotations[0].ID != "needs-review" {
			t.Fatalf("unexpected policy report: %+v", polled.PolicyReport)
		}
		polRec := getPath(osvHandler, "/v1/submissions/"+created.ID+"/policy-report")
		if polRec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK from GET /policy-report, got %d: %s", polRec.Code, polRec.Body.String())
		}
		var fetchedPolicyReport api.PolicyReport
		if err := json.Unmarshal(polRec.Body.Bytes(), &fetchedPolicyReport); err != nil {
			t.Fatal(err)
		}
		if fetchedPolicyReport.ID != polled.PolicyReport.ID || fetchedPolicyReport.PolicyVerdict != api.VerdictSatisfied {
			t.Fatalf("unexpected GET /policy-report body: %+v", fetchedPolicyReport)
		}
		if polled.ProviderSummary == nil || polled.ProviderSummary.Selected != 1 || polled.ProviderSummary.Completed != 1 ||
			polled.EvidenceStatus != api.EvidenceComplete || polled.PolicyVerdict != api.VerdictSatisfied {
			t.Fatalf("unexpected top-level summary fields on submission: %+v", polled)
		}
		aggRec := getPath(osvHandler, "/v1/submissions/"+created.ID+"/aggregate-report")
		if aggRec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK from GET /aggregate-report, got %d: %s", aggRec.Code, aggRec.Body.String())
		}
		var fetchedAgg api.AggregateReport
		if err := json.Unmarshal(aggRec.Body.Bytes(), &fetchedAgg); err != nil {
			t.Fatal(err)
		}
		if fetchedAgg.ID != polled.AggregateReport.ID || len(fetchedAgg.Providers) != 1 || len(fetchedAgg.ProviderRuns) != 1 {
			t.Fatalf("unexpected GET /aggregate-report body: %+v", fetchedAgg)
		}
		if polled.Policy == nil || polled.Policy.ID != "baseline-security" || polled.Policy.Version != "1.0.0" {
			t.Fatalf("expected pinned policy baseline-security@1.0.0 on submission, got %+v", polled.Policy)
		}

		badPolRec := postJSON(osvHandler, `{"artifact":{"purl":"pkg:npm/lodash@4.17.20"},"policy":"unknown-policy"}`)
		if badPolRec.Code != http.StatusUnprocessableEntity {
			t.Fatalf("expected 422 for unknown policy id, got %d: %s", badPolRec.Code, badPolRec.Body.String())
		}
		if !strings.Contains(badPolRec.Body.String(), "unknown-policy") {
			t.Fatalf("expected the error to name the unknown policy, got %s", badPolRec.Body.String())
		}
		// The error must not send a huge value back to the client.
		longPolRec := postJSON(osvHandler, `{"artifact":{"purl":"pkg:npm/lodash@4.17.20"},"policy":"`+strings.Repeat("x", 100_000)+`"}`)
		if n := strings.Count(longPolRec.Body.String(), "x"); longPolRec.Code != http.StatusUnprocessableEntity || n > 70 {
			t.Fatalf("expected a 422 that quotes about 64 characters, got %d with %d", longPolRec.Code, n)
		}
	})

	// The ID format is checked first, so a malformed ID never reaches the
	// database.
	t.Run("malformed id is a bad request", func(t *testing.T) {
		rec := getPath(handler, "/v1/submissions/not-a-valid-id")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid submission ID format, got %d", rec.Code)
		}
	})

	t.Run("well-formed but unknown id is not found", func(t *testing.T) {
		rec := getPath(handler, "/v1/submissions/submission-"+strings.Repeat("0", 32))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404 for unknown submission ID, got %d", rec.Code)
		}
	})

	t.Run("structured digest object is accepted", func(t *testing.T) {
		rec := postJSON(handler, `{"artifact":{"digest":{"algorithm":"sha256","value":"`+strings.Repeat("a", 64)+`"}}}`)
		if rec.Code != http.StatusAccepted {
			t.Fatalf("expected 202 for valid digest object, got %d: %s", rec.Code, rec.Body.String())
		}
		orch.Wait()
	})
}

func TestMultipartSubmission(t *testing.T) {
	srv, orch := newTestServer(t)
	handler := srv.Routes()

	// addFile adds the "content" file part to a multipart body.
	addFile := func(mw *multipart.Writer) {
		fw, err := mw.CreateFormFile("content", "express.tgz")
		if err != nil {
			t.Errorf("create file part: %v", err)
			return
		}
		_, _ = fw.Write([]byte("sample-package-bytes"))
	}

	tests := []struct {
		name  string
		build func(mw *multipart.Writer)
		want  int
	}{
		{"content alone is accepted", addFile, http.StatusAccepted},
		{"content with Open VSX policy and mediaType fields is accepted", func(mw *multipart.Writer) {
			addFile(mw)
			_ = mw.WriteField("mediaType", "application/octet-stream")
			_ = mw.WriteField("policy", "baseline-security")
		}, http.StatusAccepted},
		{"content with unknown policy is a validation failure", func(mw *multipart.Writer) {
			addFile(mw)
			_ = mw.WriteField("policy", "does-not-exist")
		}, http.StatusUnprocessableEntity},
		{"purl with content is a validation failure", func(mw *multipart.Writer) {
			_ = mw.WriteField("purl", "pkg:npm/express@4.19.2")
			addFile(mw)
		}, http.StatusUnprocessableEntity},
		// The part's own type wins, but a malformed field is still an error.
		{"malformed mediaType next to a typed part is a validation failure", func(mw *multipart.Writer) {
			part, err := mw.CreatePart(textproto.MIMEHeader{
				"Content-Disposition": {`form-data; name="content"; filename="express.tgz"`},
				"Content-Type":        {"application/gzip"},
			})
			if err != nil {
				t.Error(err)
				return
			}
			_, _ = part.Write([]byte("sample-package-bytes"))
			_ = mw.WriteField("mediaType", "not a type;;")
		}, http.StatusUnprocessableEntity},
		{"unknown field is a bad request", func(mw *multipart.Writer) {
			_ = mw.WriteField("unexpected", "value")
		}, http.StatusBadRequest},
		// An empty digest field still counts as a second field.
		{"purl with empty digest is a validation failure", func(mw *multipart.Writer) {
			_ = mw.WriteField("purl", "pkg:npm/express@4.19.2")
			_ = mw.WriteField("digest", "")
		}, http.StatusUnprocessableEntity},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := postMultipart(t, handler, "/v1/submissions", tt.build)
			if rec.Code != tt.want {
				t.Fatalf("got %d, want %d: %s", rec.Code, tt.want, rec.Body.String())
			}
		})
	}

	orch.Wait()
}
