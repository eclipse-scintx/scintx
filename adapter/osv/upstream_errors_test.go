// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package osv

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/eclipse-scintx/scintx/adapter"
)

// fakeOSV is a test server whose answers a test can change between calls.
// A status of zero means 200.
type fakeOSV struct {
	// queryStatus and queryBody answer POST /v1/query.
	queryStatus int
	queryBody   string
	// recordStatus and recordBody answer GET /v1/vulns/{id}.
	recordStatus int
	recordBody   string
	// endlessPages makes every query page point to a next page.
	endlessPages bool
	// delay is how long the server waits before it answers with nothing.
	delay time.Duration

	pagesServed int
}

func (f *fakeOSV) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case f.delay > 0:
		time.Sleep(f.delay)
	case r.URL.Path != queryEndpoint:
		writeAnswer(w, f.recordStatus, f.recordBody)
	case f.endlessPages:
		f.pagesServed++
		_, _ = fmt.Fprintf(w, `{"vulns":[],"next_page_token":"tok-%d"}`, f.pagesServed)
	default:
		writeAnswer(w, f.queryStatus, f.queryBody)
	}
}

func writeAnswer(w http.ResponseWriter, status int, body string) {
	if status != 0 {
		w.WriteHeader(status)
	}
	_, _ = w.Write([]byte(body))
}

// TestEvaluateUpstreamErrorClassification checks the error code and the
// retry flag of every way the OSV API can fail an evaluation (#97).
func TestEvaluateUpstreamErrorClassification(t *testing.T) {
	const (
		stubPage       = `{"vulns":[{"id":"GHSA-stub","modified":"2026-01-01T00:00:00Z"}]}`
		serverDelay    = 80 * time.Millisecond
		requestTimeout = 15 * time.Millisecond
	)
	validReq := adapter.EvaluationRequest{
		Artifact: adapter.ArtifactInput{PURL: "pkg:npm/lodash@4.17.20"}, RequestedCapabilities: []adapter.Capability{adapter.CapabilityVulnerabilities},
	}
	fake := &fakeOSV{}
	srv := httptest.NewServer(fake)
	a := NewAdapter(Config{BaseURL: srv.URL}, srv.Client())

	for _, tc := range []struct {
		name  string
		osv   fakeOSV
		want  adapter.ErrorCode
		retry bool
	}{
		{"query HTTP 401", fakeOSV{queryStatus: http.StatusUnauthorized}, adapter.ErrAuthFailed, false},
		{"query HTTP 403", fakeOSV{queryStatus: http.StatusForbidden}, adapter.ErrAuthFailed, false},
		{"query HTTP 429", fakeOSV{queryStatus: http.StatusTooManyRequests}, adapter.ErrRateLimited, true},
		{"query HTTP 400", fakeOSV{queryStatus: http.StatusBadRequest}, adapter.ErrUpstreamUnavailable, false},
		{"query HTTP 502", fakeOSV{queryStatus: http.StatusBadGateway}, adapter.ErrUpstreamUnavailable, true},
		{"query body is not JSON", fakeOSV{queryBody: `not-json`}, adapter.ErrMalformedResponse, false},
		{"query body is JSON null", fakeOSV{queryBody: `null`}, adapter.ErrMalformedResponse, false},
		{"query body is an error object", fakeOSV{queryBody: `{"error":"unexpected object"}`}, adapter.ErrMalformedResponse, false},
		{"query record has no id", fakeOSV{queryBody: `{"vulns":[{"summary":"no id"}]}`}, adapter.ErrMalformedResponse, false},
		{"page token repeats", fakeOSV{queryBody: `{"vulns":[],"next_page_token":"same"}`}, adapter.ErrMalformedResponse, false},
		{"pages never end", fakeOSV{endlessPages: true}, adapter.ErrMalformedResponse, false},
		{"full record is not JSON", fakeOSV{queryBody: stubPage, recordBody: `not-json`}, adapter.ErrMalformedResponse, false},
		{"full record is JSON null", fakeOSV{queryBody: stubPage, recordBody: `null`}, adapter.ErrMalformedResponse, false},
		{"full record has no id", fakeOSV{queryBody: stubPage, recordBody: `{"summary":"missing id"}`}, adapter.ErrMalformedResponse, false},
		{"full record has another id", fakeOSV{queryBody: stubPage, recordBody: `{"id":"GHSA-wrong-id","summary":"mismatched hydrated id"}`}, adapter.ErrMalformedResponse, false},
		{"full record HTTP 429", fakeOSV{queryBody: stubPage, recordStatus: http.StatusTooManyRequests}, adapter.ErrRateLimited, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			*fake = tc.osv
			if _, err := a.Evaluate(context.Background(), validReq); !isAdapterError(err, tc.want, tc.retry) {
				t.Fatalf("got err=%+v, want code=%s retryable=%v", err, tc.want, tc.retry)
			}
		})
	}

	t.Run("request deadline passes", func(t *testing.T) {
		*fake = fakeOSV{delay: serverDelay}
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
