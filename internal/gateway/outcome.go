// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package gateway

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/eclipse-scintx/scintx/api"
	"github.com/eclipse-scintx/scintx/internal/policy"
)

// This file holds the final storage writes of one execution attempt:
// completed, failed, retry later, and released for shutdown. Every write
// logs its error, so storage problems stay visible.

// finalWriteTimeout bounds each final write except a completed result,
// which is bounded by its lease (see saveWhileLeaseHeld).
const finalWriteTimeout = 10 * time.Second

// finalWriteContext returns a fresh context for a final write.
//
// The worker context cannot be used here. During shutdown it is already
// canceled, yet the result of a finished attempt must still be saved. The
// timeout keeps a hung database from blocking shutdown forever.
func finalWriteContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), finalWriteTimeout)
}

// completeSubmission records a successful attempt as "completed".
//
// status is api.SubmissionCompleted, or api.SubmissionPartial when at least
// one adapter failed while another produced a report. Both are saved the same
// way, so they share this function. leaseDeadline is the local deadline of
// this attempt's lease (see startLeaseHeartbeat).
func (o *Orchestrator) completeSubmission(sub api.Submission, status api.SubmissionStatus, leaseDeadline time.Time) {
	log := slog.With("id", sub.ID, "attempt", sub.Attempts)
	// Transition a copy so sub stays "running" if the transition is refused.
	completedSub := sub
	if err := completedSub.TransitionTo(status, "", time.Now().UTC()); err != nil {
		log.Error("cannot mark submission "+string(status), "error", err)
		o.failSubmission(&sub, api.ReasonInternalError, "internal execution error")
		return
	}
	o.finalizeTerminalReports(&completedSub)
	err := o.saveWhileLeaseHeld(completedSub, leaseDeadline)
	switch {
	case err == nil:
		// The submission is finished and saved. Nobody needs its uploaded
		// bytes any more, so delete them right now.
		o.deleteContent(completedSub)
	case errors.Is(err, ErrStaleAttempt):
		log.Warn("completed result discarded: a newer attempt owns this submission")
	default:
		// Do NOT mark the submission failed here. The work succeeded and only
		// the save failed. The row stays "running", and the next claim runs
		// it again, or fails it when no try is left.
		log.Error("saving the completed result failed until the lease ran out", "error", err)
	}
}

// saveWhileLeaseHeld saves a finished result until the save sticks, a newer
// attempt fences it, or this attempt's lease runs out.
//
// Once the lease runs out, the next claim may find the try budget spent and
// mark the submission "failed". So a brief database error on the last try
// would throw away a finished scan if the save were not retried. While the
// lease holds, no other worker can claim the row, so retrying is safe.
//
// The retries use the heartbeat's cadence: a lease always has room for more
// than one of them.
func (o *Orchestrator) saveWhileLeaseHeld(sub api.Submission, leaseDeadline time.Time) error {
	ctx, cancel := context.WithDeadline(context.Background(), leaseDeadline)
	defer cancel()
	followWall := o.storeFollowsWallClock()
	retry := time.NewTicker(o.heartbeatInterval())
	defer retry.Stop()
	for {
		err := o.store.PutSubmission(ctx, sub)
		if err == nil || errors.Is(err, ErrStaleAttempt) {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case now := <-retry.C:
			if leaseDeadlineReached(now, leaseDeadline, followWall) {
				return err
			}
			slog.Warn("saving the completed result failed; retrying while the lease holds",
				"id", sub.ID, "attempt", sub.Attempts, "error", err)
		}
	}
}

// failSubmission records a terminal "failed" state with a completion reason and
// a public error message.
func (o *Orchestrator) failSubmission(sub *api.Submission, reason api.SubmissionReason, errMsg string) {
	if sub.Status.IsTerminal() {
		return
	}
	log := slog.With("id", sub.ID, "attempt", sub.Attempts)
	sub.Reason = reason
	if err := sub.TransitionTo(api.SubmissionFailed, errMsg, time.Now().UTC()); err != nil {
		log.Error("cannot mark submission failed", "error", err)
		return
	}
	o.finalizeTerminalReports(sub)
	ctx, cancel := finalWriteContext()
	defer cancel()
	if err := o.store.PutSubmission(ctx, *sub); err != nil {
		if !errors.Is(err, ErrStaleAttempt) {
			log.Error("saving the failed state failed; the submission will run again after its lease expires", "error", err)
		}
		// Keep the uploaded bytes here. The failed state was not saved, so
		// this submission (or the newer attempt that owns it) still runs.
		return
	}
	o.deleteContent(*sub)
}

// scheduleRetry makes the submission claimable again after a backoff delay.
//
// DelayRetry sets lease_until to now + delay and leaves the row "running".
// No worker may claim a row whose lease is still in the future, so the lease
// works as a "not before" timer. When it runs out, the normal poll loop
// claims the row as the next attempt. The poll timer ticks once a second
// (see pollLoop in worker.go), so the retry starts up to one second after
// the delay has run out.
//
// Clearing the lease instead would run the retry at once, and a provider
// answering "429" would use up every attempt within a millisecond.
//
// RenewLease cannot set the delay. It only moves a lease forward (see the
// Store interface), and a retry delay is often shorter than the lease that
// is left. So the delay has its own store method.
func (o *Orchestrator) scheduleRetry(sub api.Submission, cause error) {
	delay := o.retryDelay(sub, cause)
	log := slog.With("id", sub.ID, "attempt", sub.Attempts)
	log.Warn("attempt failed with a retryable error; retrying after backoff", "retryIn", delay.String(), "error", cause)
	ctx, cancel := finalWriteContext()
	defer cancel()
	// Uncommitted reports from a failed attempt are not written to the
	// "running" row during retry backoff: if a subsequent attempt's lease
	// expires at maxAttempts, ClaimNextSubmission marks that row "failed",
	// and a "failed" submission must never retain a "completed" provider
	// report from an earlier partial attempt.
	if err := o.store.DelayRetry(ctx, sub.ID, sub.Attempts, time.Now(), delay); err != nil {
		log.Error("scheduling the retry failed; it will run when the current lease expires", "error", err)
	}
}

// releaseForShutdown hands a submission back when a graceful shutdown cut its
// attempt short. It does two things:
//
//  1. It adds one to Interruptions, so this attempt does not count toward
//     the attempt cap. Otherwise each deploy during a long scan would use
//     up one attempt, and the third deploy would fail the scan for good.
//  2. It clears the lease, so the next gateway instance can claim the
//     submission with no wait.
//
// These are two writes. If the first fails, the attempt counts toward the
// cap. If the second fails, the lease runs out by itself.
func (o *Orchestrator) releaseForShutdown(sub api.Submission) {
	log := slog.With("id", sub.ID, "attempt", sub.Attempts)
	ctx, cancel := finalWriteContext()
	defer cancel()
	sub.Interruptions++
	// Clear any reports, reason, or policy report produced before shutdown
	// canceled the attempt so a "running" submission never exposes aborted
	// attempt state.
	sub.Reports = nil
	sub.Reason = ""
	sub.ProviderSummary = nil
	sub.EvidenceStatus = ""
	sub.PolicyVerdict = ""
	sub.AggregateReport = nil
	sub.PolicyReport = nil
	if err := o.store.PutSubmission(ctx, sub); err != nil {
		if errors.Is(err, ErrStaleAttempt) {
			return // A newer attempt owns the submission. Leave it alone.
		}
		log.Warn("recording the shutdown interruption failed; this attempt will count toward the cap", "error", err)
	}
	if err := o.store.ReleaseLease(ctx, sub.ID, sub.Attempts); err != nil {
		log.Warn("releasing the lease on shutdown failed; it will expire by itself", "error", err)
	}
}

func (o *Orchestrator) policyFor(sub api.Submission) *policy.Policy {
	if pinned := policy.Pinned(sub); pinned != nil {
		return pinned
	}
	if sub.Policy != nil {
		pol, err := o.policies.Resolve(sub.Policy.ID)
		if err != nil || pol.Definition().Version != sub.Policy.Version {
			return nil
		}
		return pol
	}
	if o.policy != nil {
		return o.policy
	}
	return policy.Default()
}
