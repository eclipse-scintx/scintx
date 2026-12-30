// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package gateway

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eclipse-scintx/scintx/adapter"
	"github.com/eclipse-scintx/scintx/adapter/ossindex"
	"github.com/eclipse-scintx/scintx/adapter/osv"
	"github.com/eclipse-scintx/scintx/api"
	"github.com/eclipse-scintx/scintx/internal/config"
)

// The policy's evaluationDeadline counts from the acceptance of a submission
// and covers every attempt (#68). The deadline here is an hour, so that no test
// has to measure how long something took.
func TestEvaluationDeadlineCoversEveryAttempt(t *testing.T) {
	const deadline = time.Hour
	dir := t.TempDir()
	body := "schemaVersion: \"1\"\nid: hour\nname: Hour\nversion: 1.0.0\ncapabilities: [vulnerabilities]\n" +
		"violations:\n  any:\n    description: Any finding\n    when: vulnerabilities.findings.size() > 0\nevaluationDeadline: 1h\n"
	if err := os.WriteFile(filepath.Join(dir, "hour.yaml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	policies := withPolicies(loadPolicies(t, dir))
	artifact := api.ArtifactInput{PURL: "pkg:npm/lodash@4.17.20"}
	submit := func(t *testing.T, orch *Orchestrator) api.Submission {
		t.Helper()
		sub, err := orch.SubmitWithPolicy(context.Background(), artifact, nil, "hour")
		if err != nil {
			t.Fatal(err)
		}
		return sub
	}
	// failing records when each attempt must end, and asks for a retry.
	failing := func(ends chan<- time.Time) hookFunc {
		return func(ctx context.Context, _ api.Submission) error {
			end, _ := ctx.Deadline()
			ends <- end
			return ErrRetryable
		}
	}

	t.Run("a retry gets no extra time", func(t *testing.T) {
		store, ends := NewMemoryStore(), make(chan time.Time, DefaultMaxAttempts)
		orch := newOrchestrator(config.Default(), store, policies, withTestSettings(0, 2*deadline, failing(ends)),
			withRetryBackoff(time.Millisecond), withPollInterval(time.Millisecond))
		defer orch.Shutdown()
		sub := submit(t, orch)
		waitForStatus(t, store, sub.ID, api.SubmissionFailed)
		if len(ends) != DefaultMaxAttempts {
			t.Fatalf("%d attempts ran, want %d", len(ends), DefaultMaxAttempts)
		}
		for range DefaultMaxAttempts {
			if end := <-ends; !end.Equal(sub.AcceptedAt.Add(deadline)) {
				t.Errorf("an attempt may run until %s, want one hour after %s", end, sub.AcceptedAt)
			}
		}
	})

	t.Run("the gateway limit still ends an attempt earlier", func(t *testing.T) {
		store, ends := NewMemoryStore(), make(chan time.Time, DefaultMaxAttempts)
		orch := newOrchestrator(config.Default(), store, policies, withTestSettings(0, time.Minute, failing(ends)),
			withRetryBackoff(2*deadline))
		defer orch.Shutdown()
		sub := submit(t, orch)
		waitForStatus(t, store, sub.ID, api.SubmissionFailed)
		if end := <-ends; !end.Before(sub.AcceptedAt.Add(deadline / 2)) {
			t.Errorf("the attempt may run until %s, want about a minute after %s", end, sub.AcceptedAt)
		}
	})

	t.Run("no retry after the deadline, and good reports are kept", func(t *testing.T) {
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/query" {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{}`))
		}))
		defer upstream.Close()
		store := NewMemoryStore()
		orch := newOrchestrator(config.Default(), store, policies, withRetryBackoff(2*deadline), func(o *Orchestrator) {
			o.adapters = []adapter.ProviderAdapter{
				osv.NewAdapter(osv.Config{BaseURL: upstream.URL}, upstream.Client()),
				ossindex.NewAdapter(ossindex.Config{BaseURL: upstream.URL, Token: "t"}, upstream.Client()),
			}
		})
		defer orch.Shutdown()
		got := waitForStatus(t, store, submit(t, orch).ID, api.SubmissionPartial)
		if got.Attempts != 1 || got.Reason != api.ReasonPartialProviderFailure || got.ProviderSummary.Completed != 1 {
			t.Fatalf("attempts=%d reason=%q summary=%+v, want one attempt that keeps the OSV report", got.Attempts, got.Reason, got.ProviderSummary)
		}
	})

	t.Run("a long Retry-After does not cancel the retry of another provider", func(t *testing.T) {
		var osvCalls, ossCalls atomic.Int32
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/query" {
				// This wait still fits now, but not once OSV has answered.
				ossCalls.Add(1)
				w.Header().Set("Retry-After", "3599")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			if osvCalls.Add(1) == 1 {
				time.Sleep(1200 * time.Millisecond)
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{}`))
		}))
		defer upstream.Close()
		store := NewMemoryStore()
		orch := newOrchestrator(config.Default(), store, policies, withRetryBackoff(time.Millisecond), withPollInterval(time.Millisecond), func(o *Orchestrator) {
			o.maxExecutionDuration = 2 * deadline
			o.adapters = []adapter.ProviderAdapter{
				osv.NewAdapter(osv.Config{BaseURL: upstream.URL}, upstream.Client()),
				ossindex.NewAdapter(ossindex.Config{BaseURL: upstream.URL, Token: "t"}, upstream.Client()),
			}
		})
		defer orch.Shutdown()
		got := waitForStatus(t, store, submit(t, orch).ID, api.SubmissionPartial)
		if got.Attempts != 2 || got.ProviderSummary.Completed != 1 {
			t.Errorf("attempts=%d summary=%+v, want OSV to answer on the second attempt", got.Attempts, got.ProviderSummary)
		}
		if n := ossCalls.Load(); n != 1 {
			t.Errorf("OSS Index was asked %d times, although it asked to wait", n)
		}
		if e := vulnCheck(got.Reports[1]).Error; e == nil || e.Code != api.ErrRateLimited || e.Retryable {
			t.Errorf("OSS Index error %+v, want a final rate_limited", e)
		}
	})

	t.Run("a Retry-After past the end of this attempt is still retried", func(t *testing.T) {
		var ossCalls atomic.Int32
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.URL.Path == "/v1/query":
				time.Sleep(1200 * time.Millisecond)
				_, _ = w.Write([]byte(`{}`))
			case ossCalls.Add(1) == 1:
				// The wait fits into the attempt now, but not once OSV has answered.
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(http.StatusTooManyRequests)
			default:
				_, _ = w.Write([]byte(`[{"coordinates":"pkg:npm/lodash@4.17.20","vulnerabilities":[]}]`))
			}
		}))
		defer upstream.Close()
		store := NewMemoryStore()
		orch := newOrchestrator(config.Default(), store, policies, withRetryBackoff(time.Millisecond), withPollInterval(time.Millisecond), func(o *Orchestrator) {
			o.maxExecutionDuration = 2 * time.Second
			o.adapters = []adapter.ProviderAdapter{
				osv.NewAdapter(osv.Config{BaseURL: upstream.URL}, upstream.Client()),
				ossindex.NewAdapter(ossindex.Config{BaseURL: upstream.URL, Token: "t"}, upstream.Client()),
			}
		})
		defer orch.Shutdown()
		if got := waitForStatus(t, store, submit(t, orch).ID, api.SubmissionCompleted); got.Attempts != 2 {
			t.Errorf("attempts=%d, want OSS Index to answer on the second", got.Attempts)
		}
	})

	t.Run("an unsupported artifact keeps its reason after the deadline", func(t *testing.T) {
		store := NewMemoryStore()
		sub := api.Submission{
			SchemaVersion: api.SchemaVersionV1, ID: api.NewID("submission"), Status: api.SubmissionAccepted,
			AcceptedAt: time.Now().Add(-2 * deadline).UTC(), Policy: &api.PolicyReportRef{ID: "hour", Version: "1.0.0"},
			Artifact: api.ArtifactInput{Digest: &api.Digest{Algorithm: "sha256", Value: strings.Repeat("a", 64)}},
		}
		if err := store.PutSubmission(context.Background(), sub); err != nil {
			t.Fatal(err)
		}
		orch := newOrchestrator(config.Default(), store, policies, func(o *Orchestrator) {
			o.adapters = []adapter.ProviderAdapter{osv.NewAdapter(osv.Config{}, nil)}
		})
		defer orch.Shutdown()
		if got := waitForStatus(t, store, sub.ID, api.SubmissionFailed); got.Reason != api.ReasonUnsupportedArtifact {
			t.Errorf("reason=%q, want %s", got.Reason, api.ReasonUnsupportedArtifact)
		}
	})

	t.Run("a submission claimed after its deadline fails closed", func(t *testing.T) {
		store := NewMemoryStore()
		sub := api.Submission{
			SchemaVersion: api.SchemaVersionV1, ID: api.NewID("submission"), Status: api.SubmissionAccepted,
			AcceptedAt: time.Now().Add(-2 * deadline).UTC(), Artifact: artifact, Policy: &api.PolicyReportRef{ID: "hour", Version: "1.0.0"},
		}
		if err := store.PutSubmission(context.Background(), sub); err != nil {
			t.Fatal(err)
		}
		hook, _ := hangingHook()
		// The short gateway limit only makes this test fail fast without the deadline.
		orch := newOrchestrator(config.Default(), store, policies, withTestSettings(0, time.Second, hook))
		defer orch.Shutdown()
		got := waitForStatus(t, store, sub.ID, api.SubmissionFailed)
		if got.Reason != api.ReasonExecutionTimeout || !strings.Contains(got.Error, "evaluation deadline of 1h0m0s") {
			t.Errorf("reason=%q error=%q, want execution_timeout naming the deadline", got.Reason, got.Error)
		}
		if got.PolicyVerdict != api.VerdictUndetermined {
			t.Errorf("verdict %q, want undetermined", got.PolicyVerdict)
		}
	})
}
