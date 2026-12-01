// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package gateway

import (
	"context"
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eclipse-scintx/scintx/api"
	"github.com/eclipse-scintx/scintx/internal/config"
)

// TestHeartbeatKeepsSlowExecutionAlive runs a task that takes several times
// the lease. It only finishes on attempt 1 if the heartbeat keeps renewing.
func TestHeartbeatKeepsSlowExecutionAlive(t *testing.T) {
	const (
		// A renewal must land before the lease runs out. Under -race SQLite
		// is slow, and a lease of 15ms failed about 1 run in 6.
		lease    = 150 * time.Millisecond
		scanTime = 3 * lease
	)
	store, err := OpenStore("file:" + filepath.ToSlash(filepath.Join(t.TempDir(), "heartbeat.db")))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	hook := func(execCtx context.Context, _ api.Submission) error {
		select {
		case <-time.After(scanTime):
			return nil
		case <-execCtx.Done():
			return execCtx.Err()
		}
	}
	orch := newOrchestrator(config.Default(), store, withTestSettings(lease, 0, hook))
	defer orch.Shutdown()

	ctx := context.Background()
	slowSub, err := orch.Submit(ctx, api.ArtifactInput{PURL: "pkg:npm/react@18.3.1"})
	if err != nil {
		t.Fatal(err)
	}
	orch.Wait()

	finalSlow, ok, err := store.GetSubmission(ctx, slowSub.ID)
	if err != nil || !ok || finalSlow.Status != api.SubmissionCompleted || finalSlow.Attempts != 1 {
		t.Fatalf("expected slow submission to complete on attempt 1 via heartbeat, got %+v", finalSlow)
	}
}

// TestHeartbeatInterval checks the renewal interval and its floor.
func TestHeartbeatInterval(t *testing.T) {
	for _, tc := range []struct {
		name  string
		lease time.Duration
		want  time.Duration
	}{
		{"default lease", DefaultLeaseDuration, DefaultLeaseDuration / leaseRenewalsPerLease},
		{"a tiny lease is floored", time.Millisecond, minHeartbeatInterval},
		{"a zero lease is floored", 0, minHeartbeatInterval},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := &Orchestrator{leaseDuration: tc.lease}
			if got := o.heartbeatInterval(); got != tc.want {
				t.Fatalf("heartbeatInterval() = %v, want %v", got, tc.want)
			}
		})
	}
}

type partitionStore struct {
	Store
	failRenew atomic.Bool
}

func (p *partitionStore) RenewLease(ctx context.Context, id string, attempt int, now time.Time, d time.Duration) error {
	if p.failRenew.Load() {
		return errors.New("simulated database network partition")
	}
	return p.Store.RenewLease(ctx, id, attempt, now, d)
}

func TestHeartbeatLocalLeaseExpiryOnDBPartition(t *testing.T) {
	ps := &partitionStore{Store: NewMemoryStore()}
	ps.failRenew.Store(true)

	var canceledByLeaseLoss atomic.Bool
	hook := func(execCtx context.Context, sub api.Submission) error {
		if sub.Attempts == 1 {
			// Attempt 1 experiences a DB partition: wait for local leaseDeadline to cancel execCtx.
			<-execCtx.Done()
			canceledByLeaseLoss.Store(true)
			// Heal the partition after Attempt 1 aborts so Attempt 2 can succeed.
			ps.failRenew.Store(false)
			return execCtx.Err()
		}
		return nil
	}
	const lease = 12 * time.Millisecond
	// The time limit is far away, so only the lost lease can cancel execCtx.
	orch := newOrchestrator(config.Default(), ps, withTestSettings(lease, testWaitTimeout, hook))
	defer orch.Shutdown()

	sub, err := orch.Submit(context.Background(), api.ArtifactInput{PURL: "pkg:npm/lodash@4.17.20"})
	if err != nil {
		t.Fatal(err)
	}
	orch.Wait()

	if !canceledByLeaseLoss.Load() {
		t.Fatal("expected worker to cancel execCtx when local leaseDeadline expired during DB partition")
	}
	got, _, _ := ps.GetSubmission(context.Background(), sub.ID)
	if got.Status != api.SubmissionCompleted || got.Attempts != 2 {
		t.Fatalf("expected attempt 1 to abort on lease loss and attempt 2 to complete, got status=%q attempts=%d", got.Status, got.Attempts)
	}
}
