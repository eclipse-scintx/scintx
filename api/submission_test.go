// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package api

import (
	"testing"
	"time"
)

func TestSubmissionStateMachineFailClosed(t *testing.T) {
	now := time.Now().UTC()

	// The steps of each subtest build on each other: every one starts from
	// the status the step before it left behind.
	t.Run("completed is reached in order and is terminal", func(t *testing.T) {
		var sub Submission
		if err := sub.TransitionTo(SubmissionRunning, "", now); err == nil {
			t.Fatal("expected error transitioning new submission directly to running")
		}

		for _, next := range []SubmissionStatus{SubmissionAccepted, SubmissionRunning, SubmissionCompleted} {
			if err := sub.TransitionTo(next, "", now); err != nil {
				t.Fatalf("TransitionTo(%s) failed: %v", next, err)
			}
		}

		if err := sub.TransitionTo(SubmissionFailed, "err", now); err == nil {
			t.Fatal("expected error transitioning from completed to failed")
		}
		if err := sub.TransitionTo(SubmissionRunning, "", now); err == nil {
			t.Fatal("expected error transitioning from completed to running")
		}
	})

	t.Run("partial is reachable from running only and is terminal", func(t *testing.T) {
		var partial Submission
		_ = partial.TransitionTo(SubmissionAccepted, "", now)
		if err := partial.TransitionTo(SubmissionPartial, "", now); err == nil {
			t.Fatal("expected error transitioning from accepted to partial")
		}
		_ = partial.TransitionTo(SubmissionRunning, "", now)
		if err := partial.TransitionTo(SubmissionPartial, "", now); err != nil {
			t.Fatalf("TransitionTo(partial) failed: %v", err)
		}
		if !partial.Status.IsTerminal() || partial.CompletedAt == nil || partial.Error != "" {
			t.Fatalf("expected a terminal partial submission with completedAt and no error, got %+v", partial)
		}
		if err := partial.TransitionTo(SubmissionCompleted, "", now); err == nil {
			t.Fatal("expected error transitioning from partial to completed")
		}
	})

	t.Run("error reason is required on failed and forbidden on other states", func(t *testing.T) {
		var sub Submission
		if err := sub.TransitionTo(SubmissionAccepted, "unexpected error", now); err == nil {
			t.Fatal("expected error when passing errMsg to non-failed transition")
		}
		_ = sub.TransitionTo(SubmissionAccepted, "", now)
		if err := sub.TransitionTo(SubmissionFailed, "", now); err == nil {
			t.Fatal("expected error when transitioning to failed with empty errMsg")
		}
	})
}
