// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package ossindex

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/eclipse-scintx/scintx/adapter"
)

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

	t.Run("credentials are missing", func(t *testing.T) {
		if _, err := NewAdapter(Config{}, nil).Evaluate(context.Background(), validReq); !isAdapterError(err, adapter.ErrAuthFailed, false) {
			t.Fatalf("expected non-retryable ErrAuthFailed, got %v", err)
		}
	})
	t.Run("invalid base URL", func(t *testing.T) {
		if _, err := NewAdapter(Config{BaseURL: "://bad", Token: "pat"}, nil).Evaluate(context.Background(), validReq); !isAdapterError(err, adapter.ErrUpstreamUnavailable, false) {
			t.Fatalf("expected non-retryable ErrUpstreamUnavailable, got %v", err)
		}
	})

	a := NewAdapter(Config{Token: "pat"}, nil)
	purl := func(p string) adapter.EvaluationRequest {
		return adapter.EvaluationRequest{Artifact: adapter.ArtifactInput{PURL: p}, RequestedCapabilities: vulnCaps}
	}
	for _, tc := range []struct {
		name string
		req  adapter.EvaluationRequest
	}{
		{"empty artifact", adapter.EvaluationRequest{RequestedCapabilities: vulnCaps}},
		{"digest only", adapter.EvaluationRequest{Artifact: adapter.ArtifactInput{Digest: &adapter.Digest{Algorithm: "sha256", Value: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}}, RequestedCapabilities: vulnCaps}},
		{"content only", adapter.EvaluationRequest{Artifact: adapter.ArtifactInput{ContentMeta: &adapter.ContentMetadata{Filename: "app.tar.gz"}}, RequestedCapabilities: vulnCaps}},
		{"unversioned PURL", purl("pkg:npm/lodash")},
		{"Maven PURL without a namespace", purl("pkg:maven/commons-text@1.9")},
		{"version range", purl("pkg:npm/lodash@^4.17.0")},
		{"version range in brackets", purl("pkg:npm/lodash@%5B4.0.0%2C4.17.20%29")},
		{"unsupported ecosystem generic", purl("pkg:generic/foo@1.0.0")},
		{"unsupported ecosystem vscode-extension", purl("pkg:vscode-extension/acme/ext@1.0.0")},
		{"unsupported capability threats", adapter.EvaluationRequest{Artifact: lodash, RequestedCapabilities: []adapter.Capability{adapter.CapabilityThreats}}},
		{"unsupported capability licenses", adapter.EvaluationRequest{Artifact: lodash, RequestedCapabilities: []adapter.Capability{adapter.CapabilityLicenses}}},
		{"no capability", adapter.EvaluationRequest{Artifact: lodash}},
	} {
		t.Run("unsupported input: "+tc.name, func(t *testing.T) {
			if _, err := a.Evaluate(context.Background(), tc.req); !isAdapterError(err, adapter.ErrUnsupportedInput, false) {
				t.Fatalf("expected non-retryable ErrUnsupportedInput, got %v", err)
			}
		})
	}
}

// TestEvaluateUpstreamErrorClassification checks the error code and the
// retry flag of every way the OSS Index API can fail an evaluation (#97).
func TestEvaluateUpstreamErrorClassification(t *testing.T) {
	const (
		serverDelay    = 80 * time.Millisecond
		requestTimeout = 15 * time.Millisecond
	)
	validReq := adapter.EvaluationRequest{
		Artifact:              adapter.ArtifactInput{PURL: "pkg:npm/lodash@4.17.20"},
		RequestedCapabilities: []adapter.Capability{adapter.CapabilityVulnerabilities},
	}
	// The server answers every request with status and body. A status of
	// zero means 200. With slow set it waits and answers nothing.
	var (
		status int
		body   string
		slow   bool
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if slow {
			time.Sleep(serverDelay)
			return
		}
		if status != 0 {
			w.WriteHeader(status)
		}
		_, _ = w.Write([]byte(body))
	}))
	a := NewAdapter(Config{BaseURL: srv.URL, Token: "pat"}, srv.Client())

	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   adapter.ErrorCode
		retry  bool
	}{
		{"HTTP 401", http.StatusUnauthorized, "", adapter.ErrAuthFailed, false},
		{"HTTP 402", http.StatusPaymentRequired, "", adapter.ErrAuthFailed, false},
		{"HTTP 403", http.StatusForbidden, "", adapter.ErrAuthFailed, false},
		{"HTTP 429", http.StatusTooManyRequests, "", adapter.ErrRateLimited, true},
		{"HTTP 400", http.StatusBadRequest, "", adapter.ErrUpstreamUnavailable, false},
		{"HTTP 502", http.StatusBadGateway, "", adapter.ErrUpstreamUnavailable, true},
		{"body is not JSON", 0, `not-json`, adapter.ErrMalformedResponse, false},
		{"body is a JSON object", 0, `{"error":"unexpected object"}`, adapter.ErrMalformedResponse, false},
		{"empty array", 0, `[]`, adapter.ErrMalformedResponse, false},
		{"component without coordinates", 0, `[{}]`, adapter.ErrMalformedResponse, false},
		{"coordinates of another package", 0, `[{"coordinates":"pkg:npm/other@1.0.0","vulnerabilities":[]}]`, adapter.ErrMalformedResponse, false},
		{"vulnerability without an id", 0, `[{"coordinates":"pkg:npm/lodash@4.17.20","vulnerabilities":[{"title":"no id"}]}]`, adapter.ErrMalformedResponse, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, body = tc.status, tc.body
			if _, err := a.Evaluate(context.Background(), validReq); !isAdapterError(err, tc.want, tc.retry) {
				t.Fatalf("got err=%+v, want code=%s retryable=%v", err, tc.want, tc.retry)
			}
		})
	}

	t.Run("request deadline passes", func(t *testing.T) {
		slow = true
		ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
		defer cancel()
		if _, err := a.Evaluate(ctx, validReq); !isAdapterError(err, adapter.ErrTimeout, true) {
			t.Fatalf("expected retryable ErrTimeout, got %v", err)
		}
	})
	t.Run("server is closed", func(t *testing.T) {
		srv.Close()
		if _, err := a.Evaluate(context.Background(), validReq); !isAdapterError(err, adapter.ErrUpstreamUnavailable, true) {
			t.Fatalf("expected retryable ErrUpstreamUnavailable, got %v", err)
		}
	})
}
