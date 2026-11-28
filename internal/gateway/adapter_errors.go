// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package gateway

import "errors"

// This file decides what one attempt returns after all adapters have run.
// It was moved out of adapter_exec.go to keep that file small.

// selectAdapterError turns the per-adapter errors of one attempt into the
// single error of that attempt. errs has one entry per matched adapter, and a
// nil entry means that adapter produced a report.
//
// The rules, in order:
//
//  1. ErrStaleAttempt wins (lease fencing). Another worker owns the
//     submission, so this attempt must stop.
//  2. A retryable error makes the whole attempt retryable. The next attempt
//     may get an answer from that provider.
//  3. A permanent (non-retryable) error fails the attempt only when no
//     adapter succeeded. Then nothing scanned the artifact, and the
//     submission must fail closed.
//  4. Otherwise the attempt succeeds and nil is returned.
//
// Rule 3 is a change. Before, one permanent error failed the whole
// submission, even when another provider had answered. For example, OSS Index
// refusing a PURL qualifier threw away a good OSV result. Now the failing
// adapter is only recorded: evaluateAdapters has already stored its errored
// ProviderReport, so a client can still see which provider failed and why.
//
// Rule 2 used to come after the permanent errors, "so a permanent failure in
// one provider never wastes retry attempts". That no longer holds. A permanent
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
	if firstRetryable != nil {
		return firstRetryable
	}
	if succeeded {
		// At least one provider answered. Permanent failures of the other
		// providers stay visible in their errored reports.
		return nil
	}
	return firstNonRetryable
}
