// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package gateway

import "errors"

// This file decides how one execution attempt ends. The decision is a pure
// function, so its order can be tested without a store or a worker.

// attemptOutcome is what ExecuteClaimedSubmission does with a finished
// attempt.
type attemptOutcome int

const (
	// outcomeLeaseLost: another worker may own the submission now. Abandon
	// the attempt and write nothing.
	outcomeLeaseLost attemptOutcome = iota
	// outcomeCompleted: the work is done. Record "completed".
	outcomeCompleted
	// outcomeNoExecutor: nothing scanned the artifact. Fail at once. A
	// retry cannot help, because no adapter appears between attempts.
	outcomeNoExecutor
	// outcomeShutdown: a graceful shutdown cut the attempt short. Release
	// the lease so the next gateway instance can claim the submission with
	// no wait. The attempt is not counted.
	outcomeShutdown
	// outcomeTimedOut: the attempt ran longer than maxExecutionDuration, or
	// past the policy's evaluation deadline, and
	// no adapter produced a report. Fail closed.
	outcomeTimedOut
	// outcomeRetry: a transient error, and attempts are left. Run the
	// submission again after a backoff.
	outcomeRetry
	// outcomePartial: at least one adapter produced a report, and no retry
	// is left for the one that failed. Keep the good report and record
	// "partial" (see selectAdapterError in adapter_errors.go).
	outcomePartial
	// outcomeFailed: any other error. Fail closed with a generic public
	// reason. With adapters, no adapter produced a report.
	outcomeFailed
)

// attemptFacts is everything decideOutcome needs to know about an attempt.
type attemptFacts struct {
	// hookErr is what the hook or the adapters returned.
	hookErr error
	// leaseLost is set when the heartbeat gave up the lease.
	leaseLost bool
	// shuttingDown is set when the worker context was canceled.
	shuttingDown bool
	// timedOut is set when the attempt ran into maxExecutionDuration or the
	// policy's evaluation deadline.
	timedOut bool
	// attemptsExhausted is set when no further attempt is allowed, or when it
	// would start after the policy's evaluation deadline.
	attemptsExhausted bool
}

// decideOutcome picks the outcome of an attempt. The first matching case
// wins, and the order matters:
//
//   - A lost lease comes first. A fenced worker must not touch storage,
//     whatever else happened.
//   - Success comes before shutdown and timeout. A run that finished right
//     at the deadline, or right as a shutdown began, must not be thrown
//     away or marked failed.
//   - Shutdown comes before timeout and retry. An attempt that a shutdown
//     cut short is handed back and not counted, whatever error the
//     interrupted hook returned.
//   - A timeout is never retried. It ends as "partial" when an adapter
//     already produced a report, and as "failed" when none did.
//   - An artifact that no provider takes is not a timeout, however late it was
//     claimed. More time would not help, and the reason must say so.
func decideOutcome(f attemptFacts) attemptOutcome {
	partial := isPartialResult(f.hookErr)
	retryable := errors.Is(f.hookErr, ErrRetryable)
	switch {
	case f.leaseLost || errors.Is(f.hookErr, ErrStaleAttempt):
		return outcomeLeaseLost
	case f.hookErr == nil:
		return outcomeCompleted
	case errors.Is(f.hookErr, ErrNoExecutor):
		return outcomeNoExecutor
	case f.shuttingDown:
		return outcomeShutdown
	case f.timedOut && !partial && !noProviderFits(f.hookErr):
		return outcomeTimedOut
	case !f.timedOut && retryable && !f.attemptsExhausted:
		return outcomeRetry
	case partial:
		return outcomePartial
	default:
		return outcomeFailed
	}
}

// noProviderFits reports whether err says that no provider can scan the
// artifact: each one refuses it, or the policy leaves out those that would not.
func noProviderFits(err error) bool {
	return errors.Is(err, errExcludedByPolicy) || isUnsupportedInputError(err)
}
