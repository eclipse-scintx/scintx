// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package gateway

import "errors"

// This file decides what one attempt returns after all adapters have run.
// It was moved out of adapter_exec.go to keep that file small.

// partialResultError says: at least one adapter produced a report, and at
// least one adapter failed. cause is the error of a failed adapter.
//
// ExecuteClaimedSubmission uses it to end a submission as "partial" instead
// of "failed". Unwrap returns the cause, so errors.Is(err, ErrRetryable) still
// tells whether another attempt may help.
type partialResultError struct{ cause error }

func (e *partialResultError) Error() string { return "partial result: " + e.cause.Error() }
func (e *partialResultError) Unwrap() error { return e.cause }

// isPartialResult reports whether err says that some adapter succeeded and
// some adapter failed.
func isPartialResult(err error) bool {
	var pe *partialResultError
	return errors.As(err, &pe)
}

// selectAdapterError turns the per-adapter errors of one attempt into the
// single error of that attempt. errs has one entry per matched adapter, and a
// nil entry means that adapter produced a report.
//
// The rules, in order:
//
//  1. ErrStaleAttempt wins (lease fencing). Another worker owns the
//     submission, so this attempt must stop.
//  2. No adapter failed: nil is returned.
//  3. A retryable error is picked before a permanent one. The next attempt
//     may get an answer from that provider.
//  4. When at least one adapter succeeded, the picked error is wrapped in a
//     partialResultError. The submission then ends as "partial" once no
//     retry is left, and not as "failed".
//  5. When no adapter succeeded, the picked error is returned as it is.
//     Nothing scanned the artifact, so the submission must fail closed.
//
// Rule 4 is a change. Before, one permanent error failed the whole
// submission, even when another provider had answered. For example, OSS Index
// refusing a PURL qualifier threw away a good OSV result. Now the failing
// adapter is only recorded: evaluateAdapters has already stored its errored
// ProviderReport, so a client can still see which provider failed and why.
//
// Rule 3 used to be the other way round, "so a permanent failure in one
// provider never wastes retry attempts". That no longer holds. A permanent
// error does not fail the submission by itself any more, so the retry is the
// only way the other provider can still deliver a result.
func selectAdapterError(errs []error) error {
	var firstRetryable, firstNonRetryable error
	succeeded := false
	for _, err := range errs {
		switch {
		case err == nil:
			succeeded = true
		case errors.Is(err, ErrStaleAttempt):
			return err
		case errors.Is(err, ErrRetryable):
			if firstRetryable == nil {
				firstRetryable = err
			}
		case firstNonRetryable == nil:
			firstNonRetryable = err
		}
	}
	picked := firstRetryable
	if picked == nil {
		picked = firstNonRetryable
	}
	if picked == nil {
		return nil
	}
	if succeeded {
		// At least one provider answered. The failures of the other
		// providers stay visible in their errored reports.
		return &partialResultError{cause: picked}
	}
	return picked
}
