// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package osv

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/eclipse-scintx/scintx/adapter"
)

// TestEmptyResultsAndCapabilityFiltering checks that an empty OSV answer is
// a completed report with no findings, and that a report holds only the
// capabilities that were requested (#97).
func TestEmptyResultsAndCapabilityFiltering(t *testing.T) {
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }))
	defer srv.Close()
	a := NewAdapter(Config{BaseURL: srv.URL}, srv.Client())

	for _, emptyPayload := range []string{`{}`, `{"vulns": []}`, `{"vulns": null}`} {
		t.Run("empty result "+emptyPayload, func(t *testing.T) {
			body = emptyPayload
			res, err := a.Evaluate(context.Background(), adapter.EvaluationRequest{
				Artifact:              adapter.ArtifactInput{PURL: "pkg:npm/lodash@4.17.21"},
				RequestedCapabilities: []adapter.Capability{adapter.CapabilityVulnerabilities, adapter.CapabilityThreats},
			})
			if err != nil || len(res.Report.Capabilities[adapter.CapabilityVulnerabilities].Checks[adapter.CheckKnownVulnerabilities].Findings) != 0 ||
				len(res.Report.Capabilities[adapter.CapabilityThreats].Checks[adapter.CheckMalware].Findings) != 0 {
				t.Fatalf("expected evaluated empty findings slices, got %+v err=%v", res, err)
			}
		})
	}
	for _, capOnly := range []adapter.Capability{adapter.CapabilityVulnerabilities, adapter.CapabilityThreats} {
		t.Run("only "+string(capOnly)+" requested", func(t *testing.T) {
			body = `{"vulns":[{"id":"GHSA-1111-2222-3333","summary":"vuln"},{"id":"MAL-2026-0001","summary":"malware"}]}`
			res, err := a.Evaluate(context.Background(), adapter.EvaluationRequest{
				Artifact: adapter.ArtifactInput{PURL: "pkg:npm/lodash@4.17.20"}, RequestedCapabilities: []adapter.Capability{capOnly},
			})
			if err != nil || len(res.Report.Capabilities) != 1 || res.Report.Capabilities[capOnly].Status != adapter.CapabilityStatusCompleted {
				t.Fatalf("unexpected selective report %+v err=%v", res, err)
			}
		})
	}
}

func TestCheckAvailabilityStates(t *testing.T) {
	if st := NewAdapter(Config{BaseURL: "://bad"}, nil).CheckAvailability(context.Background()); st.State != adapter.StateUnconfigured || st.Available || st.Reasons[0] != adapter.ReasonInvalidConfiguration {
		t.Fatalf("expected invalid_configuration, got %+v", st)
	}
	if st := NewAdapter(Config{BaseURL: "https://mirror.example.com", RequireAuth: true}, nil).CheckAvailability(context.Background()); st.State != adapter.StateUnconfigured || st.Reasons[0] != adapter.ReasonMissingCredentials {
		t.Fatalf("expected missing_credentials, got %+v", st)
	}

	var statusCode int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(statusCode) }))
	a := NewAdapter(Config{BaseURL: srv.URL}, srv.Client())

	for _, tc := range []struct {
		code   int
		state  adapter.AvailabilityState
		avail  bool
		reason adapter.ReasonCode
	}{
		{http.StatusOK, adapter.StateReady, true, ""},
		{http.StatusTooManyRequests, adapter.StateDegraded, true, adapter.ReasonRateLimited},
		{http.StatusUnauthorized, adapter.StateUnreachable, false, adapter.ReasonAuthenticationFailed},
		{http.StatusForbidden, adapter.StateUnreachable, false, adapter.ReasonAuthenticationFailed},
		{http.StatusServiceUnavailable, adapter.StateUnreachable, false, adapter.ReasonUpstreamUnreachable},
	} {
		statusCode = tc.code
		if st := a.CheckAvailability(context.Background()); st.State != tc.state || st.Available != tc.avail || (tc.reason != "" && st.Reasons[0] != tc.reason) {
			t.Fatalf("HTTP %d: got %+v, want state=%s avail=%v reason=%s", tc.code, st, tc.state, tc.avail, tc.reason)
		}
	}
	srv.Close()
	if st := a.CheckAvailability(context.Background()); st.State != adapter.StateUnreachable || st.Available || st.Reasons[0] != adapter.ReasonUpstreamUnreachable {
		t.Fatalf("expected unreachable on closed server, got %+v", st)
	}
}

// isAdapterError reports whether err is an AdapterError with the given code
// and retry flag.
func isAdapterError(err error, code adapter.ErrorCode, retryable bool) bool {
	var ae *adapter.AdapterError
	return errors.As(err, &ae) && ae.Code == code && ae.Retryable == retryable
}

// TestEvaluateFailsClosedBeforeAnyRequest checks the errors that Evaluate
// reports without a network call (#97).
func TestEvaluateFailsClosedBeforeAnyRequest(t *testing.T) {
	vulnCaps := []adapter.Capability{adapter.CapabilityVulnerabilities}
	lodash := adapter.ArtifactInput{PURL: "pkg:npm/lodash@4.17.20"}
	validReq := adapter.EvaluationRequest{Artifact: lodash, RequestedCapabilities: vulnCaps}

	t.Run("required mirror token is missing", func(t *testing.T) {
		if _, err := NewAdapter(Config{RequireAuth: true}, nil).Evaluate(context.Background(), validReq); !isAdapterError(err, adapter.ErrAuthFailed, false) {
			t.Fatalf("expected non-retryable ErrAuthFailed, got %v", err)
		}
	})
	t.Run("invalid base URL", func(t *testing.T) {
		if _, err := NewAdapter(Config{BaseURL: "://bad"}, nil).Evaluate(context.Background(), validReq); !isAdapterError(err, adapter.ErrUpstreamUnavailable, false) {
			t.Fatalf("expected non-retryable ErrUpstreamUnavailable, got %v", err)
		}
	})

	a := NewAdapter(Config{}, nil)
	for _, tc := range []struct {
		name string
		req  adapter.EvaluationRequest
	}{
		{"empty artifact", adapter.EvaluationRequest{RequestedCapabilities: vulnCaps}},
		{"unversioned PURL", adapter.EvaluationRequest{Artifact: adapter.ArtifactInput{PURL: "pkg:npm/lodash"}, RequestedCapabilities: vulnCaps}},
		{"Maven PURL without a namespace", adapter.EvaluationRequest{Artifact: adapter.ArtifactInput{PURL: "pkg:maven/commons-text@1.9"}, RequestedCapabilities: vulnCaps}},
		{"VS Code PURL without a namespace", adapter.EvaluationRequest{Artifact: adapter.ArtifactInput{PURL: "pkg:vscode-extension/trivy@1.8.12"}, RequestedCapabilities: vulnCaps}},
		{"version range", adapter.EvaluationRequest{Artifact: adapter.ArtifactInput{PURL: "pkg:npm/lodash@^4.17.0"}, RequestedCapabilities: vulnCaps}},
		{"unsupported ecosystem", adapter.EvaluationRequest{Artifact: adapter.ArtifactInput{PURL: "pkg:generic/foo@1.0.0"}, RequestedCapabilities: vulnCaps}},
		{"digest only", adapter.EvaluationRequest{Artifact: adapter.ArtifactInput{Digest: &adapter.Digest{Algorithm: "sha256", Value: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}}, RequestedCapabilities: vulnCaps}},
		{"content only", adapter.EvaluationRequest{Artifact: adapter.ArtifactInput{ContentMeta: &adapter.ContentMetadata{Filename: "app.tar.gz"}}, RequestedCapabilities: vulnCaps}},
		{"unsupported capability", adapter.EvaluationRequest{Artifact: lodash, RequestedCapabilities: []adapter.Capability{adapter.CapabilityLicenses}}},
		{"no capability", adapter.EvaluationRequest{Artifact: lodash}},
	} {
		t.Run("unsupported input: "+tc.name, func(t *testing.T) {
			if _, err := a.Evaluate(context.Background(), tc.req); !isAdapterError(err, adapter.ErrUnsupportedInput, false) {
				t.Fatalf("expected non-retryable ErrUnsupportedInput, got %v", err)
			}
		})
	}
}
