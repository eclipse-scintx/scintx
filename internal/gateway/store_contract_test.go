// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package gateway

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/eclipse-scintx/scintx/api"
)

// The store contract is one set of checks that every Store must pass. It runs
// against the memory store, SQLite, and (see postgres_test.go) PostgreSQL.
// One shared contract keeps the backends from drifting apart, for example
// one store allowing "running -> accepted" while another refuses it.

func TestStoreContractMemory(t *testing.T) { runStoreContract(t, NewMemoryStore()) }

func TestStoreContractSQLite(t *testing.T) {
	store, err := OpenStore("file:" + filepath.ToSlash(filepath.Join(t.TempDir(), "contract.db")))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	runStoreContract(t, store)
}

// contractMaxAttempts is the attempt cap that the contract claims with.
const contractMaxAttempts = 3

// runStoreContract needs an empty store. Its steps build on each other: each
// one starts from the rows the steps before it left behind.
func runStoreContract(t *testing.T, store Store) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	newSub := func(purl string, at time.Time) api.Submission {
		return api.Submission{SchemaVersion: api.SchemaVersionV1, ID: api.NewID("submission"), Status: api.SubmissionAccepted, AcceptedAt: at, Artifact: api.ArtifactInput{PURL: purl}}
	}
	claim := func(t *testing.T, at time.Time) (api.Submission, bool) {
		t.Helper()
		sub, ok, err := store.ClaimNextSubmission(ctx, at, time.Minute, contractMaxAttempts, nil)
		if err != nil {
			t.Fatalf("ClaimNextSubmission failed: %v", err)
		}
		return sub, ok
	}
	first := newSub("pkg:npm/first@1.0.0", now)
	second := newSub("pkg:npm/second@1.0.0", now.Add(time.Millisecond))
	// firstClaim is attempt 1 of first. reclaimed is its attempt 2.
	var firstClaim, reclaimed api.Submission

	step(t, "a duplicate ID is refused and claims go oldest first", func(t *testing.T) {
		// Insert the newer submission first to prove claims go oldest-first.
		for _, sub := range []api.Submission{second, first} {
			if err := store.PutSubmission(ctx, sub); err != nil {
				t.Fatalf("PutSubmission failed: %v", err)
			}
		}
		if err := store.PutSubmission(ctx, first); err == nil {
			t.Fatal("expected a duplicate submission ID to fail closed")
		}
		var ok bool
		firstClaim, ok = claim(t, now)
		if !ok || firstClaim.ID != first.ID || firstClaim.Status != api.SubmissionRunning || firstClaim.Attempts != 1 {
			t.Fatalf("expected the oldest submission claimed as running attempt 1, got ok=%v %+v", ok, firstClaim)
		}
	})

	step(t, "a claimed submission never goes back to accepted", func(t *testing.T) {
		back := firstClaim
		back.Status = api.SubmissionAccepted
		if err := store.PutSubmission(ctx, back); err == nil {
			t.Fatal("expected running -> accepted to be refused")
		}
		if got, _, _ := store.GetSubmission(ctx, first.ID); got.Status != api.SubmissionRunning {
			t.Fatalf("expected status to stay running, got %q", got.Status)
		}
	})

	step(t, "lease renewal is fenced by the attempt number", func(t *testing.T) {
		if err := store.RenewLease(ctx, first.ID, 2, now, time.Minute); !errors.Is(err, ErrStaleAttempt) {
			t.Fatalf("expected ErrStaleAttempt for the wrong attempt, got %v", err)
		}
		if err := store.RenewLease(ctx, first.ID, 1, now, time.Minute); err != nil {
			t.Fatalf("RenewLease failed: %v", err)
		}
	})

	// A running -> running write records a shutdown interruption.
	step(t, "a running to running write keeps the lease", func(t *testing.T) {
		firstClaim.Interruptions = 1
		if err := store.PutSubmission(ctx, firstClaim); err != nil {
			t.Fatalf("running -> running PutSubmission failed: %v", err)
		}
		// The lease of first is still active, so the next claim gets second.
		secondClaim, ok := claim(t, now)
		if !ok || secondClaim.ID != second.ID {
			t.Fatalf("expected the second submission, got ok=%v %+v", ok, secondClaim)
		}
		if _, ok := claim(t, now); ok {
			t.Fatal("expected nothing claimable while both leases are active")
		}
	})

	step(t, "a released lease is claimable again at once", func(t *testing.T) {
		if err := store.ReleaseLease(ctx, first.ID, 1); err != nil {
			t.Fatalf("ReleaseLease failed: %v", err)
		}
		var ok bool
		reclaimed, ok = claim(t, now)
		if !ok || reclaimed.ID != first.ID || reclaimed.Attempts != 2 || reclaimed.Interruptions != 1 {
			t.Fatalf("expected the first submission as attempt 2 with 1 interruption, got ok=%v %+v", ok, reclaimed)
		}
	})

	step(t, "every write of an old attempt is fenced", func(t *testing.T) {
		if err := store.ReleaseLease(ctx, first.ID, 1); !errors.Is(err, ErrStaleAttempt) {
			t.Errorf("ReleaseLease: expected ErrStaleAttempt, got %v", err)
		}
		interrupted := firstClaim
		interrupted.Interruptions++
		if err := store.PutSubmission(ctx, interrupted); !errors.Is(err, ErrStaleAttempt) {
			t.Errorf("running -> running: expected ErrStaleAttempt, got %v", err)
		}
		failed := firstClaim
		if err := failed.TransitionTo(api.SubmissionFailed, "late failure", now); err != nil {
			t.Fatal(err)
		}
		if err := store.PutSubmission(ctx, failed); !errors.Is(err, ErrStaleAttempt) {
			t.Errorf("running -> failed: expected ErrStaleAttempt, got %v", err)
		}
		if _, ok := claim(t, now); ok {
			t.Error("an old attempt gave away the lease of the new one")
		}
	})

	step(t, "a late result from an old attempt is fenced and a terminal row is final", func(t *testing.T) {
		stale := firstClaim
		_ = stale.TransitionTo(api.SubmissionCompleted, "", now)
		if err := store.PutSubmission(ctx, stale); !errors.Is(err, ErrStaleAttempt) {
			t.Fatalf("expected ErrStaleAttempt for the stale attempt, got %v", err)
		}
		_ = reclaimed.TransitionTo(api.SubmissionCompleted, "", now)
		if err := store.PutSubmission(ctx, reclaimed); err != nil {
			t.Fatalf("completing the current attempt failed: %v", err)
		}
		done := reclaimed
		done.Status = api.SubmissionFailed
		done.Reason = api.ReasonAllProvidersFailed
		done.Error = "late failure"
		if err := store.PutSubmission(ctx, done); err == nil {
			t.Fatal("expected a terminal submission to refuse further changes")
		}
	})

	// The lease of second expires again and again. Every claim up to the cap
	// succeeds. The next one marks it failed instead.
	step(t, "the attempt cap fails the submission", func(t *testing.T) {
		for attempt := 2; attempt <= contractMaxAttempts; attempt++ {
			later := now.Add(time.Duration(attempt) * time.Hour)
			if sub, ok := claim(t, later); !ok || sub.ID != second.ID || sub.Attempts != attempt {
				t.Fatalf("expected attempt %d of the second submission, got ok=%v %+v", attempt, ok, sub)
			}
		}
		if _, ok := claim(t, now.Add(10*time.Hour)); ok {
			t.Fatal("expected no claim once the attempt cap is reached")
		}
		final, _, _ := store.GetSubmission(ctx, second.ID)
		if final.Status != api.SubmissionFailed || final.Reason != api.ReasonMaxAttemptsExceeded || !strings.Contains(final.Error, "maximum execution attempts") || final.CompletedAt == nil {
			t.Fatalf("expected the exhausted submission to be failed with reason %q, got %+v", api.ReasonMaxAttemptsExceeded, final)
		}
	})

	// Every backend must agree on this.
	step(t, "partial is saved like completed: only from running, and final", func(t *testing.T) {
		third := newSub("pkg:npm/third@1.0.0", now.Add(20*time.Hour))
		if err := store.PutSubmission(ctx, third); err != nil {
			t.Fatalf("PutSubmission failed: %v", err)
		}
		thirdClaim, ok := claim(t, now.Add(20*time.Hour))
		if !ok || thirdClaim.ID != third.ID {
			t.Fatalf("expected the third submission, got ok=%v %+v", ok, thirdClaim)
		}
		_ = thirdClaim.TransitionTo(api.SubmissionPartial, "", now)
		if err := store.PutSubmission(ctx, thirdClaim); err != nil {
			t.Fatalf("saving a partial submission failed: %v", err)
		}
		if got, _, _ := store.GetSubmission(ctx, third.ID); got.Status != api.SubmissionPartial || got.Reason != api.ReasonPartialProviderFailure || got.CompletedAt == nil {
			t.Fatalf("expected a stored partial submission with reason %q, got %+v", api.ReasonPartialProviderFailure, got)
		}
		if _, ok := claim(t, now.Add(30*time.Hour)); ok {
			t.Fatal("expected a partial submission to never be claimed again")
		}
		after := thirdClaim
		after.Status = api.SubmissionCompleted
		after.Reason = api.ReasonAllProvidersCompleted
		if err := store.PutSubmission(ctx, after); err == nil {
			t.Fatal("expected a partial submission to refuse further changes")
		}
	})
}
