// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package gateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"runtime/debug"
	"sync/atomic"
	"time"

	"github.com/eclipse-scintx/scintx/api"
)

// publicFailureReason is the text stored in the public "error" field when an
// execution hook fails. The hook's own error can hold upstream URLs, tokens,
// or internal host names, so it goes to the log only. Operators can match the
// log line to the submission by its id.
const publicFailureReason = "submission execution failed"

// ErrNoExecutor is the outcome of running a submission when no execution hook
// (no provider adapter) is installed.
//
// This is a fail-closed rule. Before, such a submission was marked
// "completed" although nothing had checked the artifact, and a client could
// read that as "clean". Now it is marked "failed" with noExecutorReason, so
// no artifact is ever reported as done without a real scan.
var ErrNoExecutor = errors.New("no provider adapters are configured")

// noExecutorReason is the public "error" text for ErrNoExecutor. It names no
// internal detail, so it is safe to show to a client.
const noExecutorReason = "no provider adapters are configured; the artifact was not scanned"

// ExecuteClaimedSubmission runs a claimed submission under a bounded per-attempt
// timeout while periodically renewing its lease every leaseDuration/3.
// claimedAt is the time passed to ClaimNextSubmission for this claim.
//
// The outcome is decided in this order:
//  1. Lease lost or fenced (ErrStaleAttempt or local leaseDeadline expired):
//     abort immediately without touching storage.
//  2. The hook returned nil: the work is done, so record "completed". This
//     comes before the shutdown and timeout checks on purpose. A run that
//     finished right at the deadline, or right as a shutdown began, used to
//     be thrown away or marked failed.
//     With no hook installed at all, the submission is failed instead
//     (ErrNoExecutor), because nothing scanned it.
//  3. Parent context canceled (graceful shutdown timeout):
//     release the active lease immediately so the next gateway instance can
//     claim the submission with zero wait delay. The attempt is not counted.
//  4. Per-attempt execution timeout exceeded (maxExecutionDuration):
//     fail closed by transitioning the submission to "failed". This does not
//     apply when an adapter already produced a report (see step 6).
//  5. Transient retryable error (ErrRetryable) with remaining attempts:
//     retry after a backoff delay, up to maxAttempts.
//  6. Some adapters produced a report and some failed, and no retry is left:
//     record "partial". The reports of the adapters that answered are kept
//     (see selectAdapterError in adapter_errors.go).
//  7. Any other error: fail closed with a generic public reason.
//     With adapters, an error reaches this point only when no adapter
//     produced a report.
func (o *Orchestrator) ExecuteClaimedSubmission(ctx context.Context, sub api.Submission, claimedAt time.Time) {
	maxDur := o.maxExecutionDuration
	if maxDur <= 0 {
		maxDur = DefaultMaxExecutionDuration
	}

	execCtx, cancelExec := context.WithTimeout(ctx, maxDur)
	var leaseLost atomic.Bool
	stopHeartbeat := o.startLeaseHeartbeat(execCtx, cancelExec, sub, claimedAt, &leaseLost)
	defer stopHeartbeat()

	log := slog.With("id", sub.ID, "attempt", sub.Attempts)
	defer func() {
		if r := recover(); r != nil {
			stopHeartbeat()
			// Always log a panic. It used to vanish when the lease was lost.
			// The panic value stays out of the public error field.
			log.Error("submission execution panicked", "panic", r, "stack", string(debug.Stack()))
			if !leaseLost.Load() {
				o.failSubmission(&sub, "internal execution error")
			}
		}
	}()

	var hookErr error
	switch {
	case len(o.adapters) > 0:
		hookErr = o.evaluateAdapters(execCtx, &sub)
	case o.execHook != nil:
		// Attach OpenContent to a copy of the submission so provider adapters
		// can stream uploaded bytes via sub.Artifact.OpenContent() (#70).
		hookSub := sub
		if hookSub.Artifact.ContentMeta != nil && o.blobs != nil {
			id := hookSub.ID
			hookSub.Artifact.OpenContent = func() (io.ReadCloser, error) {
				return o.OpenContent(id)
			}
		}
		hookErr = o.execHook(execCtx, hookSub)
	default:
		// Nothing can scan this artifact. Fail closed (see ErrNoExecutor).
		hookErr = ErrNoExecutor
	}
	// Read the timeout state first: stopping the heartbeat cancels execCtx.
	timedOut := errors.Is(execCtx.Err(), context.DeadlineExceeded)
	// Stop the heartbeat before any final write. Otherwise a late renewal
	// could overwrite the lease that a retry or a shutdown release just set.
	// After this call leaseLost can no longer change.
	stopHeartbeat()

	// partial is true when some adapter succeeded and some adapter failed.
	partial := isPartialResult(hookErr)
	switch {
	case leaseLost.Load() || errors.Is(hookErr, ErrStaleAttempt):
		log.Warn("lease lost; abandoning this attempt without writing a result")
	case hookErr == nil:
		o.completeSubmission(sub, api.SubmissionCompleted)
	case errors.Is(hookErr, ErrNoExecutor):
		// Fail at once. A retry cannot help, because no adapter will
		// appear between attempts.
		log.Warn("failing submission: no provider adapters are configured")
		o.failSubmission(&sub, noExecutorReason)
	case ctx.Err() != nil:
		o.releaseForShutdown(sub)
	case timedOut && !partial:
		log.Warn("submission execution timed out", "limit", maxDur.String())
		o.failSubmission(&sub, fmt.Sprintf("submission execution timed out after %s", maxDur))
	case !timedOut && errors.Is(hookErr, ErrRetryable) && !sub.AttemptsExhausted(o.maxAttempts):
		o.scheduleRetry(sub, hookErr)
	case partial:
		// At least one adapter produced a report and no retry is left: the
		// other adapter failed for good, used up the attempts, or ran into
		// the time limit. Keep the good report and end as "partial". The
		// failed adapter's errored report says what went wrong.
		log.Warn("submission ended as partial: at least one provider adapter failed", "error", hookErr, "timedOut", timedOut)
		o.completeSubmission(sub, api.SubmissionPartial)
	default:
		log.Error("submission execution failed", "error", hookErr)
		o.failSubmission(&sub, publicFailureReason)
	}
}

// maxBackoffDoublings caps the exponential retry delay at 64 times the base
// (5s * 64 is a little over five minutes with the default backoff).
const maxBackoffDoublings = 6

// retryDelay returns how long to wait before the next retry. The first
// counted attempt waits retryBackoff, the second twice that, and so on.
// Attempts cut short by a shutdown are not counted.
func (o *Orchestrator) retryDelay(sub api.Submission) time.Duration {
	doublings := sub.Attempts - sub.Interruptions - 1
	if doublings < 0 {
		doublings = 0
	}
	if doublings > maxBackoffDoublings {
		doublings = maxBackoffDoublings
	}
	return o.retryBackoff << doublings
}
