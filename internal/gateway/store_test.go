// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package gateway

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/eclipse-scintx/scintx/api"
	"github.com/eclipse-scintx/scintx/internal/config"
)

func TestSQLStoreLeaseRecoveryAndAttemptCap(t *testing.T) {
	// crashedLease is the lease of a worker that crashes right after its
	// claim. It is short, so the test does not wait long for it to run out.
	const crashedLease = 10 * time.Millisecond
	dbPath := filepath.Join(t.TempDir(), "nested", "scintx.db")
	dsn := "file:" + filepath.ToSlash(dbPath)
	ctx := context.Background()

	store1, err := OpenStore(dsn)
	if err != nil {
		t.Fatalf("OpenStore(1) failed: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Millisecond)
	inFlight := api.Submission{
		SchemaVersion: api.SchemaVersionV1,
		ID:            api.NewID("submission"),
		Status:        api.SubmissionAccepted,
		AcceptedAt:    now,
		Artifact:      api.ArtifactInput{PURL: "pkg:npm/lodash@4.17.20"},
	}
	if err := store1.PutSubmission(ctx, inFlight); err != nil {
		t.Fatalf("PutSubmission(inFlight) failed: %v", err)
	}

	if err := store1.PutSubmission(ctx, inFlight); err == nil {
		t.Fatal("expected duplicate submission ID creation to fail closed")
	}

	claimed, ok, err := store1.ClaimNextSubmission(ctx, now, crashedLease, DefaultMaxAttempts, api.GatewayInfo{})
	if err != nil || !ok {
		t.Fatalf("ClaimNextSubmission(1) failed: err=%v ok=%v", err, ok)
	}
	if claimed.Status != api.SubmissionRunning || claimed.Attempts != 1 {
		t.Fatalf("expected running with attempts=1, got %+v", claimed)
	}

	if _, ok, err := store1.ClaimNextSubmission(ctx, now.Add(crashedLease/5), crashedLease, DefaultMaxAttempts, api.GatewayInfo{}); err != nil || ok {
		t.Fatalf("expected active lease to prevent premature claim, got ok=%v err=%v", ok, err)
	}
	if err := store1.Close(); err != nil {
		t.Fatalf("Close(1) failed: %v", err)
	}

	// Once the lease has run out, a new gateway on the same database must
	// pick the in-flight submission back up and complete it.
	time.Sleep(2 * crashedLease)

	store2, err := OpenStore(dsn)
	if err != nil {
		t.Fatalf("OpenStore(2) failed: %v", err)
	}
	defer store2.Close()

	orch := NewOrchestratorWithExecutor(config.Default(), store2, nil, succeedingHook)
	defer orch.Shutdown()
	orch.Wait()

	recovered, ok, err := store2.GetSubmission(ctx, inFlight.ID)
	if err != nil || !ok {
		t.Fatalf("GetSubmission(recovered) failed: %v, ok=%v", err, ok)
	}
	if recovered.Status != api.SubmissionCompleted || recovered.Attempts != 2 {
		t.Fatalf("expected completed with attempts=2, got %+v", recovered)
	}
}

// TestStaleAttemptIsFenced lets a second worker claim a submission after the
// first worker's lease ran out. The first worker must then be refused.
func TestStaleAttemptIsFenced(t *testing.T) {
	const (
		shortLease = 5 * time.Millisecond
		longLease  = 30 * time.Second
	)
	dsn := "file:" + filepath.ToSlash(filepath.Join(t.TempDir(), "fence.db"))
	store, err := OpenStore(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	ctx := context.Background()
	now := time.Now().UTC()
	afterExpiry := now.Add(2 * shortLease)

	sub := api.Submission{
		SchemaVersion: api.SchemaVersionV1,
		ID:            api.NewID("submission"),
		Status:        api.SubmissionAccepted,
		AcceptedAt:    now,
		Artifact:      api.ArtifactInput{PURL: "pkg:npm/lodash@4.17.20"},
	}
	if err := store.PutSubmission(ctx, sub); err != nil {
		t.Fatal(err)
	}

	worker1Claim, ok, err := store.ClaimNextSubmission(ctx, now, shortLease, DefaultMaxAttempts, api.GatewayInfo{})
	if err != nil || !ok || worker1Claim.Attempts != 1 {
		t.Fatalf("worker1 claim failed: ok=%v err=%v", ok, err)
	}
	worker2Claim, ok, err := store.ClaimNextSubmission(ctx, afterExpiry, longLease, DefaultMaxAttempts, api.GatewayInfo{})
	if err != nil || !ok || worker2Claim.Attempts != 2 {
		t.Fatalf("worker2 claim failed: ok=%v err=%v", ok, err)
	}

	t.Run("the stale worker cannot renew the lease", func(t *testing.T) {
		if err := store.RenewLease(ctx, sub.ID, worker1Claim.Attempts, afterExpiry, longLease); !errors.Is(err, ErrStaleAttempt) {
			t.Fatalf("expected ErrStaleAttempt on stale RenewLease, got %v", err)
		}
	})
	t.Run("the stale worker cannot save a result", func(t *testing.T) {
		_ = worker1Claim.TransitionTo(api.SubmissionCompleted, "", afterExpiry)
		if err := store.PutSubmission(ctx, worker1Claim); !errors.Is(err, ErrStaleAttempt) {
			t.Fatalf("expected ErrStaleAttempt on stale PutSubmission, got %v", err)
		}
	})
	t.Run("the current worker can save its result", func(t *testing.T) {
		if err := worker2Claim.TransitionTo(api.SubmissionCompleted, "", afterExpiry); err != nil {
			t.Fatal(err)
		}
		if err := store.PutSubmission(ctx, worker2Claim); err != nil {
			t.Fatalf("expected current worker2 PutSubmission to succeed, got %v", err)
		}
	})
}

func TestConcurrentLongAndShortTasksAndRetryableError(t *testing.T) {
	store := NewMemoryStore()
	cfg := config.Default()
	cfg.Gateway.Workers = 4

	longStarted := make(chan struct{})
	fastDone := make(chan struct{})
	hook := func(execCtx context.Context, sub api.Submission) error {
		if sub.Artifact.PURL == "pkg:generic/long-binary-scan@1.0.0" {
			close(longStarted)
			<-fastDone
			return nil
		}
		if sub.Attempts == 1 {
			return errors.Join(ErrRetryable, errors.New("HTTP 503 service unavailable"))
		}
		close(fastDone)
		return nil
	}
	orch := newOrchestrator(cfg, store, withTestSettings(0, 0, hook), withRetryBackoff(5*time.Millisecond))
	defer orch.Shutdown()

	longSub, _ := orch.Submit(context.Background(), api.ArtifactInput{PURL: "pkg:generic/long-binary-scan@1.0.0"})
	<-longStarted
	fastSub, _ := orch.Submit(context.Background(), api.ArtifactInput{PURL: "pkg:npm/transient-http@1.0.0"})
	orch.Wait()

	gotLong, _, _ := store.GetSubmission(context.Background(), longSub.ID)
	gotFast, _, _ := store.GetSubmission(context.Background(), fastSub.ID)
	if gotLong.Status != api.SubmissionCompleted || gotFast.Status != api.SubmissionCompleted || gotFast.Attempts != 2 {
		t.Fatalf("expected concurrent completion and retry (attempts=2), got long=%+v fast=%+v", gotLong, gotFast)
	}
}
