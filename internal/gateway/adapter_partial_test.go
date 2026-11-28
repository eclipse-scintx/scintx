// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package gateway

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/eclipse-scintx/scintx/adapter"
	"github.com/eclipse-scintx/scintx/adapter/ossindex"
	"github.com/eclipse-scintx/scintx/adapter/osv"
	"github.com/eclipse-scintx/scintx/api"
	"github.com/eclipse-scintx/scintx/internal/config"
)

// These tests cover a submission where only some of the adapters fail.
// The rule: a permanent failure of one adapter is recorded in that adapter's
// report. It does not fail the submission when another adapter answered.

// TestPermanentAdapterFailureDoesNotFailOtherAdapters runs OSV and OSS Index
// on a PURL that only OSS Index refuses. The PURL names a registry that OSS
// Index does not cover, so its adapter returns a permanent error.
func TestPermanentAdapterFailureDoesNotFailOtherAdapters(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/query" {
			_, _ = w.Write([]byte(`{"vulns":[{"id":"GHSA-35jh-r3h4-6jhm","summary":"Command Injection","database_specific":{"severity":"HIGH"}}]}`))
			return
		}
		// OSS Index must not be called at all for this PURL.
		t.Errorf("unexpected upstream call to %s", r.URL.Path)
	}))
	defer srv.Close()

	store := NewMemoryStore()
	orch := newOrchestrator(config.Default(), store, func(o *Orchestrator) {
		o.adapters = []adapter.ProviderAdapter{
			osv.NewAdapter(osv.Config{BaseURL: srv.URL}, srv.Client()),
			ossindex.NewAdapter(ossindex.Config{BaseURL: srv.URL, Token: "guide-pat"}, srv.Client()),
		}
	})
	defer orch.Shutdown()

	sub := mustSubmit(t, orch, api.ArtifactInput{PURL: "pkg:npm/lodash@4.17.20?repository_url=https://npm.internal.example"})
	got := waitForStatus(t, store, sub.ID, api.SubmissionCompleted)
	if got.Attempts != 1 || len(got.Reports) != 2 {
		t.Fatalf("expected 1 attempt and 2 reports, got attempts=%d reports=%d", got.Attempts, len(got.Reports))
	}
	// Report 0 is OSV. Its finding must survive the OSS Index failure.
	if ids := vulnFindingIDs(t, got.Reports[0]); len(ids) != 1 || ids[0] != "GHSA-35jh-r3h4-6jhm" {
		t.Fatalf("expected the OSV finding to be kept, got %v", ids)
	}
	// Report 1 is OSS Index. It must say that this adapter failed, and why.
	ossReport := string(got.Reports[1])
	if !strings.Contains(ossReport, `"provider":"ossindex"`) || !strings.Contains(ossReport, string(adapter.ErrUnsupportedInput)) {
		t.Fatalf("expected an errored ossindex report with %s, got %s", adapter.ErrUnsupportedInput, ossReport)
	}
}

// TestSelectAdapterError checks each rule of selectAdapterError by itself.
func TestSelectAdapterError(t *testing.T) {
	permanent := errors.New("permanent")
	retryable := fmt.Errorf("%w: rate limited", ErrRetryable)
	stale := fmt.Errorf("fenced: %w", ErrStaleAttempt)

	for _, tc := range []struct {
		name string
		errs []error
		want error
	}{
		{"all adapters succeeded", []error{nil, nil}, nil},
		{"one permanent failure, one success: the attempt succeeds", []error{permanent, nil}, nil},
		{"every adapter failed permanently: fail closed", []error{permanent, permanent}, permanent},
		{"retryable failure and a success: retry", []error{nil, retryable}, retryable},
		{"retryable and permanent failure: retry", []error{permanent, retryable}, retryable},
		{"a stale attempt wins over everything", []error{nil, retryable, stale}, stale},
	} {
		if got := selectAdapterError(tc.errs); !errors.Is(got, tc.want) || (tc.want == nil && got != nil) {
			t.Fatalf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}
