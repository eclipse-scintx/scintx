// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package gateway

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/eclipse-scintx/scintx/api"
	"github.com/eclipse-scintx/scintx/internal/policy"
)

type memoryEntry struct {
	sub        api.Submission
	leaseUntil time.Time
}

// MemoryStore provides thread-safe in-memory storage with lease-based claiming,
// an active pending index (avoiding O(N) scans over completed history), and
// attempt fencing.
type MemoryStore struct {
	mu          sync.RWMutex
	submissions map[string]memoryEntry
	// pending tracks only non-terminal ("accepted" and "running") submission IDs
	// so ClaimNextSubmission stays fast regardless of total completed history.
	pending map[string]struct{}
}

// NewMemoryStore creates a new in-memory gateway store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		submissions: make(map[string]memoryEntry),
		pending:     make(map[string]struct{}),
	}
}

// PutSubmission stores a new submission or updates an existing record in memory.
// It enforces the submission state machine and attempt fencing token.
func (s *MemoryStore) PutSubmission(_ context.Context, sub api.Submission) error {
	if !sub.Status.IsValid() {
		return fmt.Errorf("invalid submission status %q", sub.Status)
	}
	if !sub.Reason.ValidFor(sub.Status) {
		return fmt.Errorf("invalid submission reason %q for status %q", sub.Reason, sub.Status)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	prev, exists := s.submissions[sub.ID]
	var from api.SubmissionStatus
	if exists {
		from = prev.sub.Status
		if prev.sub.Attempts != sub.Attempts {
			return fmt.Errorf("%w: submission %s is at attempt %d, got %d", ErrStaleAttempt, sub.ID, prev.sub.Attempts, sub.Attempts)
		}
	} else if sub.Status == api.SubmissionAccepted && sub.Attempts != 0 {
		return fmt.Errorf("invalid submission state transition for %s: a claimed submission cannot return to %q", sub.ID, sub.Status)
	}
	if !api.CanTransition(from, sub.Status) {
		return fmt.Errorf("invalid submission state transition for %s: %q -> %q", sub.ID, from, sub.Status)
	}
	var lease time.Time
	if exists && !sub.Status.IsTerminal() {
		lease = prev.leaseUntil
	}
	if sub.Status.IsTerminal() {
		sub.PolicySnapshot = nil
	}
	sub.PolicySnapshot = policy.CloneDefinition(sub.PolicySnapshot)
	s.submissions[sub.ID] = memoryEntry{sub: sub, leaseUntil: lease}
	if sub.Status.IsTerminal() {
		delete(s.pending, sub.ID)
	} else {
		s.pending[sub.ID] = struct{}{}
	}
	return nil
}

// ClaimNextSubmission atomically claims the next eligible submission from the
// active pending set. Fresh submissions (fewer attempts) are prioritized ahead
// of retries, and ties are broken by AcceptedAt FIFO order.
func (s *MemoryStore) ClaimNextSubmission(_ context.Context, now time.Time, leaseDuration time.Duration, maxAttempts int) (api.Submission, bool, error) {
	if maxAttempts <= 0 {
		maxAttempts = DefaultMaxAttempts
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	// recordedAt goes into the submission's own timestamps. Lease math uses
	// now itself (see Store).
	recordedAt := now.UTC()
	for {
		var (
			bestID    string
			bestEntry memoryEntry
			found     bool
		)
		for id := range s.pending {
			entry, ok := s.submissions[id]
			if !ok || entry.sub.Status.IsTerminal() {
				delete(s.pending, id)
				continue
			}
			if !entry.leaseUntil.IsZero() && entry.leaseUntil.After(now) {
				continue
			}
			if !found || isHigherPriorityCandidate(entry.sub, id, bestEntry.sub, bestID) {
				bestID = id
				bestEntry = entry
				found = true
			}
		}
		if !found {
			return api.Submission{}, false, nil
		}

		sub := bestEntry.sub
		// AttemptsExhausted leaves out attempts that a graceful shutdown cut
		// short, so deploys cannot use up a submission's attempt budget.
		if sub.AttemptsExhausted(maxAttempts) {
			sub.Reason = api.ReasonMaxAttemptsExceeded
			reason := fmt.Sprintf("submission exceeded maximum execution attempts (%d)", maxAttempts)
			if err := sub.TransitionTo(api.SubmissionFailed, reason, recordedAt); err != nil {
				return api.Submission{}, false, err
			}
			policy.FinalizeDefault(&sub)
			sub.PolicySnapshot = nil
			s.submissions[bestID] = memoryEntry{sub: sub}
			delete(s.pending, bestID)
			continue
		}

		if err := sub.TransitionTo(api.SubmissionRunning, "", recordedAt); err != nil {
			return api.Submission{}, false, err
		}
		sub.Attempts++
		s.submissions[bestID] = memoryEntry{
			sub:        sub,
			leaseUntil: now.Add(leaseDuration),
		}
		sub.PolicySnapshot = policy.CloneDefinition(sub.PolicySnapshot)
		return sub, true, nil
	}
}

func isHigherPriorityCandidate(a api.Submission, aID string, b api.Submission, bID string) bool {
	if a.Attempts != b.Attempts {
		return a.Attempts < b.Attempts
	}
	if !a.AcceptedAt.Equal(b.AcceptedAt) {
		return a.AcceptedAt.Before(b.AcceptedAt)
	}
	return aID < bID
}

// RenewLease, DelayRetry and ReleaseLease are in memory_lease.go.

// GetSubmission retrieves a submission by ID from memory.
func (s *MemoryStore) GetSubmission(_ context.Context, id string) (api.Submission, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	entry, ok := s.submissions[id]
	entry.sub.PolicySnapshot = policy.CloneDefinition(entry.sub.PolicySnapshot)
	return entry.sub, ok, nil
}

// Ping always succeeds for an in-memory store.
func (s *MemoryStore) Ping(_ context.Context) error { return nil }

// Close is a no-op for an in-memory store.
func (s *MemoryStore) Close() error { return nil }
