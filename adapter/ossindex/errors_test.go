// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package ossindex

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/eclipse-scintx/scintx/adapter"
)

// TestEmptyResultFromAnonymousMirror checks that an answer with no
// vulnerabilities is a completed report with an empty findings list. The
// server needs no credentials, as a local mirror (#95, #97).
func TestEmptyResultFromAnonymousMirror(t *testing.T) {
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	a := NewAdapter(Config{BaseURL: srv.URL, AllowAnonymous: true}, srv.Client())
	for _, payload := range []string{
		`[{"coordinates":"pkg:npm/lodash@4.17.21","vulnerabilities":[]}]`,
		`[{"coordinates":"pkg:npm/lodash@4.17.21"}]`,
	} {
		body = payload
		res, err := a.Evaluate(context.Background(), adapter.EvaluationRequest{
			SubmissionID: "sub-clean", ProviderRunID: "run-clean",
			Artifact:              adapter.ArtifactInput{PURL: "pkg:npm/lodash@4.17.21"},
			RequestedCapabilities: []adapter.Capability{adapter.CapabilityVulnerabilities},
		})
		if err != nil {
			t.Fatalf("payload %s: Evaluate failed: %v", payload, err)
		}
		check := res.Report.Capabilities[adapter.CapabilityVulnerabilities].Checks[adapter.CheckKnownVulnerabilities]
		if check.Status != adapter.CheckStatusEvaluated || check.Findings == nil || len(check.Findings) != 0 {
			t.Fatalf("payload %s: expected empty non-nil findings slice, got %+v", payload, check)
		}
	}
}

func TestCheckAvailabilityStates(t *testing.T) {
	if st := NewAdapter(Config{BaseURL: "://bad", Token: "pat"}, nil).CheckAvailability(context.Background()); st.State != adapter.StateUnconfigured || st.Available || st.Reasons[0] != adapter.ReasonInvalidConfiguration {
		t.Fatalf("expected unconfigured for invalid URL, got %+v", st)
	}
	if st := NewAdapter(Config{BaseURL: DefaultBaseURL}, nil).CheckAvailability(context.Background()); st.State != adapter.StateUnconfigured || st.Reasons[0] != adapter.ReasonMissingCredentials {
		t.Fatalf("expected missing_credentials when token is empty, got %+v", st)
	}

	// Upstream HTTP 200, 401, 402 (Sonatype Guide cutover auth failure), 403, 429, 503, and closed server.
	var statusCode int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(statusCode) }))
	a := NewAdapter(Config{BaseURL: srv.URL, Token: "pat"}, srv.Client())

	statusCode = http.StatusOK
	if st := a.CheckAvailability(context.Background()); st.State != adapter.StateReady || !st.Available {
		t.Fatalf("expected ready on 200, got %+v", st)
	}
	statusCode = http.StatusTooManyRequests
	if st := a.CheckAvailability(context.Background()); st.State != adapter.StateDegraded || !st.Available || st.Reasons[0] != adapter.ReasonRateLimited {
		t.Fatalf("expected degraded/available on 429, got %+v", st)
	}
	for _, authStatus := range []int{http.StatusUnauthorized, http.StatusPaymentRequired, http.StatusForbidden} {
		statusCode = authStatus
		if st := a.CheckAvailability(context.Background()); st.State != adapter.StateUnreachable || st.Available || st.Reasons[0] != adapter.ReasonAuthenticationFailed {
			t.Fatalf("HTTP %d: expected authentication_failed, got %+v", authStatus, st)
		}
	}
	statusCode = http.StatusServiceUnavailable
	if st := a.CheckAvailability(context.Background()); st.State != adapter.StateUnreachable || st.Available || st.Reasons[0] != adapter.ReasonUpstreamUnreachable {
		t.Fatalf("expected unreachable on 503, got %+v", st)
	}
	srv.Close()
	if st := a.CheckAvailability(context.Background()); st.State != adapter.StateUnreachable || st.Available || st.Reasons[0] != adapter.ReasonUpstreamUnreachable {
		t.Fatalf("expected unreachable on closed server, got %+v", st)
	}
}
