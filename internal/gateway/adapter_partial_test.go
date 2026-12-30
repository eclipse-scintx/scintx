// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package gateway

import (
	"context"
	"errors"
	"fmt"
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

// These tests cover a submission where only some of the adapters fail.
// The rule: the failure of one adapter is recorded in that adapter's report.
// It does not fail the submission when another adapter answered. Such a
// submission ends as "partial".

// osvFindingJSON is the OSV answer the stub server gives in these tests.
const osvFindingJSON = `{"vulns":[{"id":"GHSA-35jh-r3h4-6jhm","summary":"Command Injection","database_specific":{"severity":"HIGH"}}]}`

// newPartialTestOrchestrator returns an orchestrator with the OSV and the
// OSS Index adapter (in that order), both pointed at the stub server.
func newPartialTestOrchestrator(store Store, srv *httptest.Server) *Orchestrator {
	return newOrchestrator(config.Default(), store, func(o *Orchestrator) {
		o.adapters = []adapter.ProviderAdapter{
			osv.NewAdapter(osv.Config{BaseURL: srv.URL}, srv.Client()),
			ossindex.NewAdapter(ossindex.Config{BaseURL: srv.URL, Token: "guide-pat"}, srv.Client()),
		}
		o.retryBackoff = 0
		o.pollInterval = 10 * time.Millisecond
	})
}

// checkPartialReports checks the two reports of a partial submission: the OSV
// finding is kept, and the OSS Index report names wantCode as the reason.
func checkPartialReports(t *testing.T, got api.Submission, wantCode adapter.ErrorCode) {
	t.Helper()
	if len(got.Reports) != 2 {
		t.Fatalf("expected 2 reports, got %d", len(got.Reports))
	}
	// The OSV finding must survive the OSS Index failure.
	if ids := vulnFindingIDs(got.Reports[osvReport]); len(ids) != 1 || ids[0] != "GHSA-35jh-r3h4-6jhm" {
		t.Fatalf("expected the OSV finding to be kept, got %v", ids)
	}
	// The OSS Index report must say that this adapter failed, and why.
	ossRep := got.Reports[ossIndexReport]
	if ossRep.Provider != ossindex.AdapterSlug || vulnCheck(ossRep).Error == nil || vulnCheck(ossRep).Error.Code != wantCode {
		t.Fatalf("expected an errored ossindex report with %s, got %+v", wantCode, ossRep)
	}
	// A partial submission is final, and it is not an error of the whole
	// submission: the top-level error stays empty and the completion reason is
	// partial_provider_failure.
	if got.CompletedAt == nil || got.Reason != api.ReasonPartialProviderFailure || got.Error != "" {
		t.Fatalf("expected completedAt, partial_provider_failure reason, and no top-level error, got completedAt=%v reason=%q error=%q", got.CompletedAt, got.Reason, got.Error)
	}
	if got.PolicyReport == nil || got.PolicyReport.PolicyVerdict != api.VerdictViolated ||
		len(got.PolicyReport.Violations) != 1 || got.PolicyReport.Violations[0].ID != "provider-run-incomplete" ||
		len(got.PolicyReport.Annotations) != 1 || got.PolicyReport.Annotations[0].ID != "needs-review" {
		t.Fatalf("expected violated policy report with provider-run-incomplete and needs-review, got %+v", got.PolicyReport)
	}
}

// TestPermanentAdapterFailureEndsAsPartial runs OSV and OSS Index where only
// OSS Index fails with a permanent error: the provider refuses the token.
func TestPermanentAdapterFailureEndsAsPartial(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/query" {
			_, _ = w.Write([]byte(osvFindingJSON))
			return
		}
		// OSS Index: a rejected token is a permanent failure.
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	store := NewMemoryStore()
	orch := newPartialTestOrchestrator(store, srv)
	defer orch.Shutdown()

	sub := mustSubmit(t, orch, api.ArtifactInput{PURL: "pkg:npm/lodash@4.17.20"})
	got := waitForStatus(t, store, sub.ID, api.SubmissionPartial)
	// A permanent error is not retried, so one attempt is enough.
	if got.Attempts != 1 {
		t.Fatalf("expected 1 attempt, got %d", got.Attempts)
	}
	checkPartialReports(t, got, adapter.ErrAuthFailed)
}

// TestPURLRefusedByEveryAdapterFails submits a PURL for a private registry.
// Neither provider covers that registry, and neither may answer with the
// findings of the public package of the same name. Both adapters refuse
// without calling their provider, so the submission fails closed.
func TestPURLRefusedByEveryAdapterFails(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected upstream call to %s", r.URL.Path)
	}))
	defer srv.Close()

	store := NewMemoryStore()
	orch := newPartialTestOrchestrator(store, srv)
	defer orch.Shutdown()

	sub := mustSubmit(t, orch, api.ArtifactInput{PURL: "pkg:npm/lodash@4.17.20?repository_url=https://npm.internal.example"})
	got := waitForStatus(t, store, sub.ID, api.SubmissionFailed)
	if got.Reason != api.ReasonUnsupportedArtifact {
		t.Fatalf("expected reason %q when every adapter rejects PURL as unsupported, got %q", api.ReasonUnsupportedArtifact, got.Reason)
	}
	for i, report := range got.Reports {
		if chk := vulnCheck(report); chk.Error == nil || chk.Error.Code != adapter.ErrUnsupportedInput {
			t.Fatalf("report %d: expected %s, got %+v", i, adapter.ErrUnsupportedInput, report)
		}
	}
	// Both adapters were selected and refused at run time, so the policy
	// counts two incomplete provider runs.
	if got.ProviderSummary.Errored != 2 || got.PolicyVerdict != api.VerdictViolated || got.EvidenceStatus != api.EvidenceUnavailable {
		t.Fatalf("expected 2 errored runs and violated/unavailable, got %+v %q/%q", got.ProviderSummary, got.PolicyVerdict, got.EvidenceStatus)
	}
}

// TestRetryableAdapterFailureEndsAsPartialAfterRetries lets one provider
// fail with a retryable error on every attempt while the other answers on
// attempt 1. Only the failing provider is retried; the settled provider is
// called once, and the submission ends as "partial".
func TestRetryableAdapterFailureEndsAsPartialAfterRetries(t *testing.T) {
	var osvCalls, ossCalls atomic.Int32
	var osv500Mode atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/query" {
			osvCalls.Add(1)
			if osv500Mode.Load() {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			_, _ = w.Write([]byte(osvFindingJSON))
			return
		}
		ossCalls.Add(1)
		if osv500Mode.Load() {
			_, _ = w.Write([]byte(`[{"coordinates":"pkg:npm/lodash@4.17.20","vulnerabilities":[{"id":"sonatype-2021-0001","title":"Command Injection","cvssScore":7.4,"cve":"CVE-2021-23337"}]}]`))
			return
		}
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()

	store := NewMemoryStore()
	orch := newPartialTestOrchestrator(store, srv)
	defer orch.Shutdown()

	t.Run("OSS Index 429 retries only OSS Index while keeping OSV", func(t *testing.T) {
		sub := mustSubmit(t, orch, api.ArtifactInput{PURL: "pkg:npm/lodash@4.17.20"})
		got := waitForStatus(t, store, sub.ID, api.SubmissionPartial)
		if got.Attempts != DefaultMaxAttempts {
			t.Fatalf("expected %d attempts before giving up on the 429, got %d", DefaultMaxAttempts, got.Attempts)
		}
		if osvCalls.Load() != 1 || ossCalls.Load() != DefaultMaxAttempts {
			t.Fatalf("expected 1 OSV call and %d OSS Index calls, got osv=%d oss=%d", DefaultMaxAttempts, osvCalls.Load(), ossCalls.Load())
		}
		checkPartialReports(t, got, adapter.ErrRateLimited)
	})

	t.Run("OSV 500 retries only OSV while keeping OSS Index", func(t *testing.T) {
		osvCalls.Store(0)
		ossCalls.Store(0)
		osv500Mode.Store(true)
		defer osv500Mode.Store(false)

		sub := mustSubmit(t, orch, api.ArtifactInput{PURL: "pkg:npm/lodash@4.17.20"})
		got := waitForStatus(t, store, sub.ID, api.SubmissionPartial)
		if got.Attempts != DefaultMaxAttempts || osvCalls.Load() != DefaultMaxAttempts || ossCalls.Load() != 1 {
			t.Fatalf("expected %d attempts, %d OSV calls, and 1 OSS Index call, got attempts=%d osv=%d oss=%d",
				DefaultMaxAttempts, DefaultMaxAttempts, got.Attempts, osvCalls.Load(), ossCalls.Load())
		}
		if ids := vulnFindingIDs(got.Reports[ossIndexReport]); len(ids) != 1 || ids[0] != "sonatype-2021-0001" {
			t.Fatalf("expected OSS Index finding kept across OSV retries, got %v", ids)
		}
	})
}

// TestSelectAdapterError checks each rule of selectAdapterError by itself.
func TestSelectAdapterError(t *testing.T) {
	permanent := errors.New("permanent")
	retryable := fmt.Errorf("%w: rate limited", ErrRetryable)
	stale := fmt.Errorf("fenced: %w", ErrStaleAttempt)

	for _, tc := range []struct {
		name        string
		errs        []error
		want        error
		wantPartial bool
	}{
		{"all adapters succeeded", []error{nil, nil}, nil, false},
		{"one permanent failure, one success: partial", []error{permanent, nil}, permanent, true},
		{"every adapter failed permanently: fail closed", []error{permanent, permanent}, permanent, false},
		{"retryable failure and a success: partial, still retryable", []error{nil, retryable}, retryable, true},
		{"retryable and permanent failure, no success: retry", []error{permanent, retryable}, retryable, false},
		{"retryable wins over permanent when one succeeded", []error{permanent, nil, retryable}, retryable, true},
		{"a stale attempt wins over everything", []error{nil, retryable, stale}, stale, false},
	} {
		got := selectAdapterError(tc.errs)
		if !errors.Is(got, tc.want) || (tc.want == nil && got != nil) {
			t.Fatalf("%s: got %v, want %v", tc.name, got, tc.want)
		}
		if isPartialResult(got) != tc.wantPartial {
			t.Fatalf("%s: isPartialResult = %v, want %v", tc.name, isPartialResult(got), tc.wantPartial)
		}
	}
}

type nilResultAdapter struct{ ossindex.Adapter }

func (*nilResultAdapter) Evaluate(context.Context, adapter.EvaluationRequest) (*adapter.EvaluationResult, error) {
	return nil, nil
}

// TestPartialWhenSiblingAdapterPanicsOrReturnsNil verifies that a panicking or
// nil-returning adapter alongside a healthy OSV adapter degrades to "partial".
func TestPartialWhenSiblingAdapterPanicsOrReturnsNil(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(osvFindingJSON))
	}))
	defer srv.Close()
	osvAd := osv.NewAdapter(osv.Config{BaseURL: srv.URL}, srv.Client())
	ossAd := ossindex.NewAdapter(ossindex.Config{BaseURL: srv.URL, Token: "pat"}, srv.Client())
	for _, bad := range []adapter.ProviderAdapter{&panicTestAdapter{Adapter: *osvAd}, &nilResultAdapter{Adapter: *ossAd}} {
		store := NewMemoryStore()
		orch := newOrchestrator(config.Default(), store, func(o *Orchestrator) { o.adapters = []adapter.ProviderAdapter{osvAd, bad} })
		got := waitForStatus(t, store, mustSubmit(t, orch, api.ArtifactInput{PURL: "pkg:npm/lodash@4.17.20"}).ID, api.SubmissionPartial)
		if len(got.Reports) != 2 || vulnCheck(got.Reports[1]).Status != adapter.CheckStatusErrored {
			t.Fatalf("expected 2 reports with second errored, got %d: %+v", len(got.Reports), got.Reports)
		}
		orch.Shutdown()
	}
}

// TestRunTimesAcrossRetries checks that a run's start time is its own. The
// provider that answered on attempt 1 keeps that time, and the retried one
// reports the start of its last attempt, not the acceptance time.
func TestRunTimesAcrossRetries(t *testing.T) {
	const backoff = 100 * time.Millisecond
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/query" {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	store := NewMemoryStore()
	orch := newOrchestrator(config.Default(), store, func(o *Orchestrator) {
		o.adapters = []adapter.ProviderAdapter{
			osv.NewAdapter(osv.Config{BaseURL: srv.URL}, srv.Client()),
			ossindex.NewAdapter(ossindex.Config{BaseURL: srv.URL, Token: "guide-pat"}, srv.Client()),
		}
		o.retryBackoff = backoff
		o.pollInterval = 5 * time.Millisecond
	})
	defer orch.Shutdown()

	sub := mustSubmit(t, orch, api.ArtifactInput{PURL: "pkg:npm/lodash@4.17.20"})
	got := waitForStatus(t, store, sub.ID, api.SubmissionPartial)
	started := map[string]time.Duration{}
	for _, run := range got.AggregateReport.ProviderRuns {
		started[run.Provider] = run.StartedAt.Sub(got.AcceptedAt)
	}
	// Two backoffs, 100ms and 200ms, pass before the third attempt.
	if started["osv"] < 0 || started["osv"] >= backoff || started["ossindex"] < 3*backoff {
		t.Fatalf("got start offsets %v, want osv on attempt 1 and ossindex after both backoffs", started)
	}
}
