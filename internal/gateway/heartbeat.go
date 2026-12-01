// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package gateway

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/eclipse-scintx/scintx/api"
)

// This file holds the lease heartbeat.

// leaseDeadlineReached reports whether this worker must stop.
//
// now.Before(deadline) uses the monotonic stopwatch when both times have
// one. PostgreSQL and the memory store follow that stopwatch, so a wall-clock
// step does not expire the lease.
//
// followWall is set for SQLite. Its lease is a wall-clock string, so a
// forward step expires the row while the stopwatch still has time left.
// The worker stops on that wall time too. Otherwise a second worker claims
// the submission this one is still running.
func leaseDeadlineReached(now, deadline time.Time, followWall bool) bool {
	if !now.Before(deadline) {
		return true
	}
	if !followWall {
		return false
	}
	// Round(0) drops the monotonic reading, so this comparison is the wall
	// clock alone. That is the clock SQLite stored.
	return !now.Round(0).Before(deadline.Round(0))
}

// storeFollowsWallClock reports whether o.store expires leases on wall time.
// Stores that do not implement WallClockLeases (memory, test fakes) keep
// the monotonic clock, and the answer is false.
func (o *Orchestrator) storeFollowsWallClock() bool {
	type wallClockLeases interface{ WallClockLeases() bool }
	w, ok := o.store.(wallClockLeases)
	return ok && w.WallClockLeases()
}

// leaseRenewalsPerLease is how many heartbeat ticks fit into one lease. With
// three, one failed renewal still leaves a second try before the lease ends.
const leaseRenewalsPerLease = 3

// minHeartbeatInterval keeps the ticker valid for very short leases. A
// ticker with a zero interval panics.
const minHeartbeatInterval = time.Millisecond

// heartbeatInterval is the time between two lease renewals.
func (o *Orchestrator) heartbeatInterval() time.Duration {
	return max(o.leaseDuration/leaseRenewalsPerLease, minHeartbeatInterval)
}

// localLeaseDeadline returns when this worker must stop, for a lease the
// store set from storeNow (a claim or a successful renewal).
//
// The local deadline must never be LATER than the lease in the database. If
// it were, this worker could keep running after another worker was already
// allowed to claim the submission. The rule "at most one worker holds an
// unexpired lease" depends on this.
//
// So storeNow must be the very reading that was passed to the store, taken
// BEFORE the call. A fresh reading taken after the call is later by the
// round-trip time of the query, and breaks the rule.
func (o *Orchestrator) localLeaseDeadline(storeNow time.Time) time.Time {
	return storeNow.Add(o.leaseDuration)
}

// startLeaseHeartbeat renews the submission lease once per heartbeatInterval
// and tracks a local leaseDeadline. This keeps multi-minute local binary
// analyses alive for their full duration while ensuring a worker cancels
// immediately if it loses database connectivity past its lease window.
//
// claimedAt is the time the store used when it set the first lease. The
// returned stop function is safe to call more than once. It returns the
// local deadline of the last lease the store granted.
func (o *Orchestrator) startLeaseHeartbeat(execCtx context.Context, cancelExec context.CancelFunc, sub api.Submission, claimedAt time.Time, leaseLost *atomic.Bool) func() time.Time {
	done := make(chan struct{})
	var wg sync.WaitGroup
	leaseDeadline := o.localLeaseDeadline(claimedAt)
	wg.Add(1)
	go func() {
		defer wg.Done()
		// Read once. The store does not change for the life of this worker.
		followWall := o.storeFollowsWallClock()
		ticker := time.NewTicker(o.heartbeatInterval())
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-execCtx.Done():
				return
			case <-ticker.C:
				now := time.Now() // A plain reading (see Store).
				if leaseDeadlineReached(now, leaseDeadline, followWall) {
					leaseLost.Store(true)
					cancelExec()
					return
				}
				// The renewal must not outlive the lease, so its context
				// ends at leaseDeadline.
				renewCtx, cancelRenew := context.WithDeadline(execCtx, leaseDeadline)
				err := o.store.RenewLease(renewCtx, sub.ID, sub.Attempts, now, o.leaseDuration)
				cancelRenew()
				if err == nil {
					leaseDeadline = o.localLeaseDeadline(now)
					continue
				}
				if errors.Is(err, ErrStaleAttempt) || leaseDeadlineReached(time.Now(), leaseDeadline, followWall) {
					leaseLost.Store(true)
					cancelExec()
					return
				}
				// A canceled context is shutdown, which the loop exits for
				// on its own. Anything else is a storage problem. Say so.
				// The next tick tries again until the deadline.
				if !errors.Is(err, context.Canceled) {
					slog.Warn("lease renewal failed; will retry until the deadline",
						"id", sub.ID, "attempt", sub.Attempts, "error", err)
				}
			}
		}
	}()
	var stopOnce sync.Once
	return func() time.Time {
		stopOnce.Do(func() {
			close(done)
			cancelExec()
			wg.Wait()
		})
		return leaseDeadline
	}
}
