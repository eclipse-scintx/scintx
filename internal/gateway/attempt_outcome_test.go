// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package gateway

import (
	"errors"
	"fmt"
	"testing"
)

// TestDecideOutcome checks each outcome, and the order between outcomes
// that can apply to the same attempt.
func TestDecideOutcome(t *testing.T) {
	permanent := errors.New("permanent")
	retryable := fmt.Errorf("%w: rate limited", ErrRetryable)
	stale := fmt.Errorf("fenced: %w", ErrStaleAttempt)
	partialPermanent := &partialResultError{cause: permanent}
	partialRetryable := &partialResultError{cause: retryable}

	for _, tc := range []struct {
		name  string
		facts attemptFacts
		want  attemptOutcome
	}{
		{"success", attemptFacts{}, outcomeCompleted},
		{"success right at the time limit", attemptFacts{timedOut: true}, outcomeCompleted},
		{"success right as a shutdown began", attemptFacts{shuttingDown: true}, outcomeCompleted},

		{"lease lost wins over success", attemptFacts{leaseLost: true}, outcomeLeaseLost},
		{"lease lost wins over shutdown", attemptFacts{leaseLost: true, shuttingDown: true, hookErr: permanent}, outcomeLeaseLost},
		{"a stale attempt error counts as a lost lease", attemptFacts{hookErr: stale}, outcomeLeaseLost},

		{"no executor", attemptFacts{hookErr: ErrNoExecutor}, outcomeNoExecutor},
		{"no executor wins over shutdown", attemptFacts{hookErr: ErrNoExecutor, shuttingDown: true}, outcomeNoExecutor},

		{"shutdown", attemptFacts{hookErr: permanent, shuttingDown: true}, outcomeShutdown},
		{"shutdown wins over timeout", attemptFacts{hookErr: permanent, shuttingDown: true, timedOut: true}, outcomeShutdown},
		{"shutdown wins over retry", attemptFacts{hookErr: retryable, shuttingDown: true}, outcomeShutdown},
		{"shutdown wins over partial", attemptFacts{hookErr: partialPermanent, shuttingDown: true}, outcomeShutdown},

		{"timeout", attemptFacts{hookErr: permanent, timedOut: true}, outcomeTimedOut},
		{"no provider selected, claimed too late", attemptFacts{hookErr: errExcludedByPolicy, timedOut: true}, outcomeFailed},
		{"a timeout is not retried", attemptFacts{hookErr: retryable, timedOut: true}, outcomeTimedOut},
		{"timeout with a report ends as partial", attemptFacts{hookErr: partialRetryable, timedOut: true}, outcomePartial},

		{"retryable error with attempts left", attemptFacts{hookErr: retryable}, outcomeRetry},
		{"partial but retryable with attempts left", attemptFacts{hookErr: partialRetryable}, outcomeRetry},
		{"retryable error with no attempt left", attemptFacts{hookErr: retryable, attemptsExhausted: true}, outcomeFailed},

		{"partial with a permanent failure", attemptFacts{hookErr: partialPermanent}, outcomePartial},
		{"partial with no attempt left", attemptFacts{hookErr: partialRetryable, attemptsExhausted: true}, outcomePartial},

		{"permanent error", attemptFacts{hookErr: permanent}, outcomeFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := decideOutcome(tc.facts); got != tc.want {
				t.Fatalf("decideOutcome(%+v) = %d, want %d", tc.facts, got, tc.want)
			}
		})
	}
}
