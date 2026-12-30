// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package gateway

import (
	"context"
	"errors"
	"fmt"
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
// This is a fail-closed rule. A client could read "completed" as "clean"
// although nothing checked the artifact. So the submission is marked
// "failed" with noExecutorReason, and no artifact is ever reported as done
// without a real scan.
var ErrNoExecutor = errors.New("no provider adapters are configured")

// errExcludedByPolicy is the outcome when an adapter supports the artifact but
// the policy selects none of them. The artifact itself is fine.
var errExcludedByPolicy = errors.New(policyExcludedReason)

// policyExcludedReason is the public "error" text for errExcludedByPolicy.
const policyExcludedReason = "the policy selects no provider that supports this artifact"

// policyNotLoadedReason is the public "error" text for a submission whose
// policy was removed between its acceptance and this attempt.
const policyNotLoadedReason = "the policy of this submission is no longer loaded; the artifact was not scanned"

// noExecutorReason is the public "error" text for ErrNoExecutor. It names no
// internal detail, so it is safe to show to a client.
const noExecutorReason = "no provider adapters are configured; the artifact was not scanned"

// ExecuteClaimedSubmission runs a claimed submission under a bounded
// per-attempt timeout while the heartbeat keeps renewing its lease.
// claimedAt is the time passed to ClaimNextSubmission for this claim.
//
// decideOutcome (attempt_outcome.go) picks how the attempt ends.
func (o *Orchestrator) ExecuteClaimedSubmission(ctx context.Context, sub api.Submission, claimedAt time.Time) {
	// Start each claimed attempt with a clean report slice, reason, and
	// policy report so they are persisted only when this attempt reaches a
	// terminal state.
	sub.Reports = nil
	sub.Reason = ""
	sub.ProviderSummary = nil
	sub.EvidenceStatus = ""
	sub.PolicyVerdict = ""
	sub.AggregateReport = nil
	sub.PolicyReport = nil

	log := slog.With("id", sub.ID, "attempt", sub.Attempts)
	pol, ok := o.policyFor(sub)
	if !ok {
		// Another policy could be weaker than the one the client chose.
		log.Error("failing submission: its policy is not loaded", "policy", sub.Policy.ID, "version", sub.Policy.Version)
		o.failSubmission(&sub, api.ReasonInternalError, policyNotLoadedReason)
		return
	}
	polDef := pol.Definition()
	maxDur := o.executionLimit(polDef)
	timeoutMsg := fmt.Sprintf("submission execution timed out after %s", maxDur)
	attemptEnd := time.Now().Add(maxDur)
	// Retries share the policy's deadline, so a later attempt gets less time.
	evalDeadline, hasDeadline := evaluationDeadline(sub, polDef)
	if hasDeadline && evalDeadline.Before(attemptEnd) {
		attemptEnd = evalDeadline
		timeoutMsg = fmt.Sprintf("submission timed out: the policy's evaluation deadline of %s has passed", polDef.ParsedDeadline)
	}

	execCtx, cancelExec := context.WithDeadline(ctx, attemptEnd)
	var leaseLost atomic.Bool
	stopHeartbeat := o.startLeaseHeartbeat(execCtx, cancelExec, sub, claimedAt, &leaseLost)
	defer stopHeartbeat()

	defer func() {
		if r := recover(); r != nil {
			stopHeartbeat()
			// Always log a panic, even when the lease is lost.
			// The panic value stays out of the public error field.
			log.Error("submission execution panicked", "panic", r, "stack", string(debug.Stack()))
			if !leaseLost.Load() {
				o.clearSettledRuns(sub.ID)
				if o.execHook != nil {
					sub.Reports = nil
				}
				o.failSubmission(&sub, api.ReasonInternalError, "internal execution error")
			}
		}
	}()

	var hookErr error
	switch {
	case len(o.adapters) > 0:
		hookErr = o.evaluateAdapters(execCtx, &sub, polDef)
	case o.execHook != nil:
		hookSub := sub
		hookSub.Artifact = o.artifactWithOpenContent(sub)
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
	leaseDeadline := stopHeartbeat()

	// A retry that starts after the deadline could not run any provider. End
	// now instead, with the reports there are.
	retryTooLate := hasDeadline && !time.Now().Add(o.retryDelay(sub, hookErr)).Before(evalDeadline)
	outcome := decideOutcome(attemptFacts{
		hookErr:           hookErr,
		leaseLost:         leaseLost.Load(),
		shuttingDown:      ctx.Err() != nil,
		timedOut:          timedOut,
		attemptsExhausted: sub.AttemptsExhausted(o.maxAttempts) || retryTooLate,
	})
	// Only a retry needs the settled runs. After a shutdown or a lost lease,
	// the next attempt may run on another gateway.
	if outcome != outcomeRetry {
		o.clearSettledRuns(sub.ID)
	}
	switch outcome {
	case outcomeLeaseLost:
		log.Warn("lease lost; abandoning this attempt without writing a result")
	case outcomeCompleted:
		o.completeSubmission(sub, api.SubmissionCompleted, leaseDeadline)
	case outcomeNoExecutor:
		log.Warn("failing submission: no provider adapters are configured")
		o.failSubmission(&sub, api.ReasonNoProvidersConfigured, noExecutorReason)
	case outcomeShutdown:
		o.releaseForShutdown(sub)
	case outcomeTimedOut:
		log.Warn("submission execution timed out", "cause", timeoutMsg)
		o.failSubmission(&sub, api.ReasonExecutionTimeout, timeoutMsg)
	case outcomeRetry:
		o.scheduleRetry(sub, hookErr)
	case outcomePartial:
		// The failed adapter's errored report says what went wrong.
		log.Warn("submission ended as partial: at least one provider adapter failed", "error", hookErr, "timedOut", timedOut)
		o.completeSubmission(sub, api.SubmissionPartial, leaseDeadline)
	default:
		// outcomeFailed. It is the default so that an outcome this switch
		// does not know also fails closed.
		log.Error("submission execution failed", "error", hookErr)
		reason, publicErr := api.ReasonAllProvidersFailed, publicFailureReason
		switch {
		case errors.Is(hookErr, errExcludedByPolicy):
			reason, publicErr = api.ReasonNoProvidersConfigured, policyExcludedReason
		case isUnsupportedInputError(hookErr):
			reason = api.ReasonUnsupportedArtifact
		}
		o.failSubmission(&sub, reason, publicErr)
	}
}

// evaluationDeadline returns when the policy stops waiting for providers. It
// counts from the acceptance of the submission (#68), so waiting for a worker,
// retries and restarts all use up the same time. It returns false when the
// policy sets no deadline.
func evaluationDeadline(sub api.Submission, polDef api.PolicyDefinition) (time.Time, bool) {
	return sub.AcceptedAt.Add(polDef.ParsedDeadline), polDef.ParsedDeadline > 0
}

// executionLimit returns the longest time one attempt may run: the policy's
// evaluationDeadline, but never longer than the gateway's own limit. An attempt
// that starts late gets less (see evaluationDeadline).
func (o *Orchestrator) executionLimit(polDef api.PolicyDefinition) time.Duration {
	limit := o.maxExecutionDuration
	if limit <= 0 {
		limit = DefaultMaxExecutionDuration
	}
	if polDef.ParsedDeadline > 0 {
		limit = min(limit, polDef.ParsedDeadline)
	}
	return limit
}

// maxBackoffDoublings caps the exponential retry delay at 64 times the base
// (5s * 64 is a little over five minutes with the default backoff).
const maxBackoffDoublings = 6

// retryDelay returns how long to wait before the next retry. The first
// counted attempt waits retryBackoff, the second twice that, and so on, or
// the upstream Retry-After duration when it is longer (#74). Attempts cut
// short by a shutdown are not counted.
func (o *Orchestrator) retryDelay(sub api.Submission, cause error) time.Duration {
	doublings := sub.Attempts - sub.Interruptions - 1
	if doublings < 0 {
		doublings = 0
	}
	if doublings > maxBackoffDoublings {
		doublings = maxBackoffDoublings
	}
	return max(o.retryBackoff<<doublings, retryAfterOf(cause))
}
