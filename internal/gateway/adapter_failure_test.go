// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package gateway

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eclipse-scintx/scintx/adapter"
	"github.com/eclipse-scintx/scintx/adapter/ossindex"
	"github.com/eclipse-scintx/scintx/adapter/osv"
	"github.com/eclipse-scintx/scintx/api"
	"github.com/eclipse-scintx/scintx/internal/config"
)

// These tests cover submissions where every adapter fails (#97).

// TestAdversarialAdapterFailures verifies permanent auth/malformed failure
// precedence and persistent 429 retry exhaustion.
func TestAdversarialAdapterFailures(t *testing.T) {
	// The stub server answers by mode. Each subtest sets its own mode.
	const (
		modeAuthVs429 = "auth-vs-429"
		modeAlways429 = "always-429"
		modeMalformed = "malformed"
	)
	var mode atomic.Value
	var osvCalls, ossCalls atomic.Int32
	mode.Store(modeAuthVs429)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/query" {
			osvCalls.Add(1)
		} else {
			ossCalls.Add(1)
		}
		switch mode.Load().(string) {
		case modeAuthVs429:
			if r.URL.Path == "/v1/query" {
				w.WriteHeader(http.StatusTooManyRequests)
			} else {
				w.WriteHeader(http.StatusPaymentRequired)
			}
		case modeAlways429:
			w.WriteHeader(http.StatusTooManyRequests)
		case modeMalformed:
			_, _ = w.Write([]byte(`not-json`))
		}
	}))
	defer srv.Close()

	store := NewMemoryStore()
	osvAdapter := osv.NewAdapter(osv.Config{BaseURL: srv.URL}, srv.Client())
	ossAdapter := ossindex.NewAdapter(ossindex.Config{BaseURL: srv.URL, Token: "bad-pat"}, srv.Client())
	orch := newOrchestrator(config.Default(), store, func(o *Orchestrator) {
		o.adapters = []adapter.ProviderAdapter{osvAdapter, ossAdapter}
		o.retryBackoff = 0
		o.pollInterval = 10 * time.Millisecond
	})
	defer orch.Shutdown()
	// submitAndFail submits a PURL in the given mode and waits for "failed".
	submitAndFail := func(t *testing.T, serverMode string) api.Submission {
		t.Helper()
		mode.Store(serverMode)
		sub := mustSubmit(t, orch, api.ArtifactInput{PURL: "pkg:npm/lodash@4.17.20"})
		got := waitForStatus(t, store, sub.ID, api.SubmissionFailed)
		if got.PolicyReport == nil || got.PolicyReport.PolicyVerdict != api.VerdictViolated ||
			len(got.PolicyReport.Violations) != 1 || got.PolicyReport.Violations[0].ID != "provider-run-incomplete" {
			t.Fatalf("expected violated policy report with provider-run-incomplete on failed submission, got %+v", got.PolicyReport)
		}
		return got
	}

	// A permanent error of one adapter does not fail the submission by
	// itself, so the 429 is retried until the attempts run out. The
	// submission then fails, because no adapter ever answered.
	t.Run("a permanent 402 next to a 429 is retried until the attempts run out", func(t *testing.T) {
		got := submitAndFail(t, modeAuthVs429)
		if got.Attempts != DefaultMaxAttempts || got.Reason != api.ReasonAllProvidersFailed || len(got.Reports) != 2 {
			t.Fatalf("expected %d attempts, reason %q, and 2 reports on 402+429, got attempts=%d reason=%q reports=%d", DefaultMaxAttempts, api.ReasonAllProvidersFailed, got.Attempts, got.Reason, len(got.Reports))
		}
		if osvCalls.Load() != DefaultMaxAttempts || ossCalls.Load() != 1 {
			t.Fatalf("expected %d OSV calls and 1 OSS Index call, got osv=%d oss=%d", DefaultMaxAttempts, osvCalls.Load(), ossCalls.Load())
		}
	})

	t.Run("malformed upstream JSON fails on attempt 1 without a retry", func(t *testing.T) {
		got := submitAndFail(t, modeMalformed)
		if got.Attempts != 1 || vulnCheck(got.Reports[osvReport]).Error.Code != adapter.ErrMalformedResponse {
			t.Fatalf("expected 1 attempt with malformed_provider_response, got attempts=%d", got.Attempts)
		}
	})

	t.Run("a persistent 429 uses up every attempt and then fails", func(t *testing.T) {
		got := submitAndFail(t, modeAlways429)
		if got.Attempts != DefaultMaxAttempts || vulnCheck(got.Reports[osvReport]).Error.Code != adapter.ErrRateLimited {
			t.Fatalf("expected %d attempts on persistent 429, got attempts=%d", DefaultMaxAttempts, got.Attempts)
		}
	})
}

type panicTestAdapter struct{ osv.Adapter }

func (p *panicTestAdapter) Evaluate(_ context.Context, _ adapter.EvaluationRequest) (*adapter.EvaluationResult, error) {
	panic("simulated child goroutine adapter panic")
}

// TestAdapterPanicIsRecoveredWithProvenance verifies that a panic on an
// adapter's child goroutine fails the submission and still records a report.
func TestAdapterPanicIsRecoveredWithProvenance(t *testing.T) {
	// The adapter panics before it calls its provider, so no server is needed.
	osvAdapter := osv.NewAdapter(osv.Config{}, http.DefaultClient)
	store := NewMemoryStore()
	orch := newOrchestrator(config.Default(), store, func(o *Orchestrator) {
		o.adapters = []adapter.ProviderAdapter{&panicTestAdapter{Adapter: *osvAdapter}}
	})
	defer orch.Shutdown()

	sub := mustSubmit(t, orch, api.ArtifactInput{PURL: "pkg:npm/lodash@4.17.20"})
	got := waitForStatus(t, store, sub.ID, api.SubmissionFailed)
	if got.Reason != api.ReasonInternalError || got.Error != "internal execution error" || len(got.Reports) != 1 {
		t.Fatalf("expected internal_error reason, internal execution error, and 1 provenance report on panic, got reason=%q err=%q reports=%d", got.Reason, got.Error, len(got.Reports))
	}
}
