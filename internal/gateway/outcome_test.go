// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eclipse-scintx/scintx/api"
	"github.com/eclipse-scintx/scintx/internal/config"
)

// These tests cover how one execution attempt ends: interrupted by a
// shutdown, retried after a backoff, or saved as completed.

// TestGracefulShutdownsDoNotConsumeAttempts restarts the gateway in the
// middle of a long scan, once more than the attempt cap allows. If
// interrupted attempts counted toward the cap, the scan would fail with
// "exceeded maximum execution attempts".
func TestGracefulShutdownsDoNotConsumeAttempts(t *testing.T) {
	dsn := "file:" + filepath.ToSlash(filepath.Join(t.TempDir(), "deploys.db"))
	ctx := context.Background()
	cfg := config.Default()
	cfg.Gateway.Workers = 1
	const restarts = DefaultMaxAttempts + 1
	var id string

	for restart := 1; restart <= restarts; restart++ {
		store, err := OpenStore(dsn)
		if err != nil {
			t.Fatal(err)
		}
		hook, started := hangingHook()
		orch := newOrchestrator(cfg, store, withTestSettings(0, 0, hook))
		if restart == 1 {
			sub, err := orch.Submit(ctx, api.ArtifactInput{PURL: "pkg:npm/long-scan@1.0.0"})
			if err != nil {
				t.Fatal(err)
			}
			id = sub.ID
		}
		<-started
		shutdownMidScan(orch)

		got, _, _ := store.GetSubmission(ctx, id)
		if got.Status != api.SubmissionRunning || got.Attempts != restart || got.Interruptions != restart {
			t.Fatalf("after shutdown %d: expected running with attempts=interruptions=%d, got %+v", restart, restart, got)
		}
		_ = store.Close()
	}

	// The last start has no deploy in the way, so the scan can finish.
	store, err := OpenStore(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	orch := newOrchestrator(cfg, store, withTestSettings(0, 0, succeedingHook))
	defer orch.Shutdown()
	got := waitForStatus(t, store, id, api.SubmissionCompleted)
	if got.Attempts != restarts+1 || got.Interruptions != restarts {
		t.Fatalf("expected attempts=%d interruptions=%d, got %+v", restarts+1, restarts, got)
	}
}

// TestRetryableErrorWaitsForBackoff checks that retries are spaced out and
// that the stored error does not expose the hook's own error text.
func TestRetryableErrorWaitsForBackoff(t *testing.T) {
	const backoff = 40 * time.Millisecond
	store := NewMemoryStore()
	var mu sync.Mutex
	var calls []time.Time
	hook := func(context.Context, api.Submission) error {
		mu.Lock()
		calls = append(calls, time.Now())
		mu.Unlock()
		return errors.Join(ErrRetryable, errors.New("HTTP 429 from https://provider.internal/api?token=secret"))
	}
	// A retry is found by the poll timer, which ticks once a second by
	// default. A 5ms poll keeps this test fast. It can only make a retry run
	// sooner, so the "at least one backoff" checks below lose nothing.
	orch := newOrchestrator(config.Default(), store, withTestSettings(0, 0, hook), withRetryBackoff(backoff),
		withPollInterval(5*time.Millisecond))
	defer orch.Shutdown()

	sub, err := orch.Submit(context.Background(), api.ArtifactInput{PURL: "pkg:npm/rate-limited@1.0.0"})
	if err != nil {
		t.Fatal(err)
	}
	got := waitForStatus(t, store, sub.ID, api.SubmissionFailed)

	mu.Lock()
	defer mu.Unlock()
	if len(calls) != 3 || got.Attempts != 3 {
		t.Fatalf("expected 3 attempts, got %d calls and attempts=%d", len(calls), got.Attempts)
	}
	// The delay doubles: one backoff before attempt 2, two before attempt 3.
	if gap := calls[1].Sub(calls[0]); gap < backoff {
		t.Fatalf("attempt 2 ran after %s, want at least %s", gap, backoff)
	}
	if gap := calls[2].Sub(calls[1]); gap < 2*backoff {
		t.Fatalf("attempt 3 ran after %s, want at least %s", gap, 2*backoff)
	}
	// The public error must be the fixed reason. No sentinel text, no newline,
	// and nothing from the upstream error.
	if got.Error != publicFailureReason || strings.ContainsAny(got.Error, "\n") || strings.Contains(got.Error, "secret") {
		t.Fatalf("unexpected public error %q", got.Error)
	}
}

// flakySaveStore fails the first attempt to save a "completed" state.
type flakySaveStore struct {
	Store
	failed atomic.Bool
}

func (f *flakySaveStore) PutSubmission(ctx context.Context, sub api.Submission) error {
	if sub.Status == api.SubmissionCompleted && f.failed.CompareAndSwap(false, true) {
		return errors.New("simulated brief database error")
	}
	return f.Store.PutSubmission(ctx, sub)
}

// TestBriefSaveErrorDoesNotFailASuccessfulRun checks that a run which
// succeeded is not marked "failed" just because one save went wrong, also
// when that run was the last try.
func TestBriefSaveErrorDoesNotFailASuccessfulRun(t *testing.T) {
	for _, tc := range []struct {
		name        string
		maxAttempts int
	}{
		{"with tries left", DefaultMaxAttempts},
		{"on the last try", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &flakySaveStore{Store: NewMemoryStore()}
			var runs atomic.Int32
			hook := func(context.Context, api.Submission) error {
				runs.Add(1)
				return nil
			}
			// A short lease and poll make a wrong second claim show up
			// within the test.
			orch := newOrchestrator(config.Default(), store, withTestSettings(50*time.Millisecond, 0, hook),
				withPollInterval(5*time.Millisecond), func(o *Orchestrator) { o.maxAttempts = tc.maxAttempts })
			defer orch.Shutdown()

			sub, err := orch.Submit(context.Background(), api.ArtifactInput{PURL: "pkg:npm/saved-late@1.0.0"})
			if err != nil {
				t.Fatal(err)
			}
			var got api.Submission
			eventually(t, func() bool {
				got, _, _ = store.GetSubmission(context.Background(), sub.ID)
				return got.Status.IsTerminal()
			}, func() string { return fmt.Sprintf("no verdict in time: last=%+v", got) })
			if got.Status != api.SubmissionCompleted || got.Attempts != 1 || got.Error != "" || runs.Load() != 1 {
				t.Fatalf("expected completed by the one scan with no error, got %+v after %d scans", got, runs.Load())
			}
		})
	}
}

// TestSuccessAtTheDeadlineIsCompleted checks that a hook which returns nil
// is recorded as completed even if the time limit passed while it finished.
func TestSuccessAtTheDeadlineIsCompleted(t *testing.T) {
	store := NewMemoryStore()
	hook := func(execCtx context.Context, _ api.Submission) error {
		<-execCtx.Done() // The limit has now passed...
		return nil       // ...but the work did finish.
	}
	orch := newOrchestrator(config.Default(), store, withTestSettings(5*time.Second, 20*time.Millisecond, hook))
	defer orch.Shutdown()

	sub, err := orch.Submit(context.Background(), api.ArtifactInput{PURL: "pkg:npm/photo-finish@1.0.0"})
	if err != nil {
		t.Fatal(err)
	}
	got := waitForStatus(t, store, sub.ID, api.SubmissionCompleted)
	if got.Attempts != 1 {
		t.Fatalf("expected completed on attempt 1, got %+v", got)
	}
}

// TestRunningRowsNeverPersistUncommittedReports verifies that scheduleRetry
// and releaseForShutdown do not write uncommitted reports onto a "running" row.
func TestRunningRowsNeverPersistUncommittedReports(t *testing.T) {
	store := NewMemoryStore()
	orch := &Orchestrator{store: store, retryBackoff: time.Minute}
	now := time.Now().UTC()
	sub := api.Submission{SchemaVersion: api.SchemaVersionV1, ID: api.NewID("submission"), Status: api.SubmissionAccepted, AcceptedAt: now, Artifact: api.ArtifactInput{PURL: "pkg:npm/a@1.0.0"}}
	_ = store.PutSubmission(context.Background(), sub)
	claimed, _, _ := store.ClaimNextSubmission(context.Background(), now, time.Minute, 3)
	claimed.Reports = []json.RawMessage{json.RawMessage(`{"status":"completed"}`)}
	orch.scheduleRetry(claimed, ErrRetryable)
	orch.releaseForShutdown(claimed)
	if got, _, _ := store.GetSubmission(context.Background(), sub.ID); len(got.Reports) != 0 {
		t.Fatalf("expected running submission to have no uncommitted reports, got %s", got.Reports)
	}
}
