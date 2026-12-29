// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package gateway

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/eclipse-scintx/scintx/api"
	"github.com/eclipse-scintx/scintx/internal/policy"
)

// The two "find" queries below find the next claimable row. They have names
// so the tests can check their query plans. The status filter is written
// exactly like the WHERE clause of idx_submissions_queue (see sql_schema.go).
// That match is what lets the database use the index.
//
// Each query takes two arguments: the new lease, then "now" (see leaseArg in
// sql_lease.go for what they are in each dialect). It hands the new lease
// back as its third column. On SQLite that is just the argument again. On
// PostgreSQL it is the lease as the DATABASE's clock sees it. Reading it
// back lets one piece of Go code write the lease for both dialects, and it
// means the expiry check and the new lease use the very same "now".
//
// The two "claim" updates recheck the row the SELECT just read. See
// claimOneCandidate for why status and lease are in the WHERE.
const (
	findClaimableSQLite = `
SELECT payload_json, attempts, ? FROM submissions
WHERE status IN ('accepted', 'running') AND (lease_until = '' OR lease_until <= ?)
ORDER BY attempts ASC, accepted_at ASC
LIMIT 1`
	claimUpdateSQLite = `UPDATE submissions SET status = ?, attempts = ?, lease_until = ?, completed_at = ?, payload_json = ? WHERE id = ? AND attempts = ? AND status IN ('accepted', 'running') AND (lease_until = '' OR lease_until <= ?)`
)

var (
	findClaimablePostgres = `
SELECT payload_json, attempts, ` + pgClock("$1") + ` FROM submissions
WHERE status IN ('accepted', 'running') AND (lease_until = '' OR lease_until <= ` + pgClock("$2") + `)
ORDER BY attempts ASC, accepted_at ASC
LIMIT 1
FOR UPDATE SKIP LOCKED`
	claimUpdatePostgres = `UPDATE submissions SET status = $1, attempts = $2, lease_until = $3, completed_at = $4, payload_json = $5 WHERE id = $6 AND attempts = $7 AND status IN ('accepted', 'running') AND (lease_until = '' OR lease_until <= ` + pgClock("$8") + `)`
)

// claimResult says what claimOneCandidate did with the best candidate row.
type claimResult int

const (
	// queueEmpty: no row is claimable at all.
	queueEmpty claimResult = iota
	// candidateSkipped: the candidate is not ours to run, so the caller
	// should look at the next row. Either it was out of attempts and is
	// marked failed now, or another worker changed the row first.
	candidateSkipped
	// candidateClaimed: the submission is claimed for running.
	candidateClaimed
)

// ClaimNextSubmission atomically claims the next eligible submission in
// "accepted" or "running" state whose lease is unset or expired (lease_until <= now).
// Fresh submissions (lower attempts) are prioritized ahead of retries so
// transient retries never head-of-line block new submissions.
func (s *SQLStore) ClaimNextSubmission(ctx context.Context, now time.Time, leaseDuration time.Duration, maxAttempts int, gw api.GatewayInfo) (api.Submission, bool, error) {
	if maxAttempts <= 0 {
		maxAttempts = DefaultMaxAttempts
	}
	for {
		sub, result, err := s.claimOneCandidate(ctx, now, leaseDuration, maxAttempts, gw)
		switch {
		case err != nil:
			return api.Submission{}, false, err
		case result == queueEmpty:
			return api.Submission{}, false, nil
		case result == candidateClaimed:
			return sub, true, nil
		}
	}
}

// RenewLease, DelayRetry and ReleaseLease are in sql_lease.go.

// claimOneCandidate looks at the single best candidate row. The submission
// it returns is only set for candidateClaimed.
func (s *SQLStore) claimOneCandidate(ctx context.Context, now time.Time, leaseDuration time.Duration, maxAttempts int, gw api.GatewayInfo) (api.Submission, claimResult, error) {
	// recordedAt goes into the submission's own timestamps. The lease does
	// not use it (see leaseArg).
	recordedAt := now.UTC()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return api.Submission{}, queueEmpty, err
	}
	defer func() { _ = tx.Rollback() }()

	var (
		payload      string
		prevAttempts int
		newLease     string
	)
	findQuery := s.dialect(findClaimableSQLite, findClaimablePostgres)
	err = tx.QueryRowContext(ctx, findQuery, s.leaseArg(now, leaseDuration), s.leaseArg(now, 0)).Scan(&payload, &prevAttempts, &newLease)
	if errors.Is(err, sql.ErrNoRows) {
		return api.Submission{}, queueEmpty, nil
	}
	if err != nil {
		return api.Submission{}, queueEmpty, err
	}

	var sub api.Submission
	if err := json.Unmarshal([]byte(payload), &sub); err != nil {
		return api.Submission{}, queueEmpty, err
	}

	// AttemptsExhausted leaves out attempts that a graceful shutdown cut
	// short, so deploys cannot use up a submission's attempt budget.
	exhausted := sub.AttemptsExhausted(maxAttempts)
	var completedAt sql.NullString

	if exhausted {
		sub.Reason = api.ReasonMaxAttemptsExceeded
		reason := fmt.Sprintf("submission exceeded maximum execution attempts (%d)", maxAttempts)
		if err := sub.TransitionTo(api.SubmissionFailed, reason, recordedAt); err != nil {
			return api.Submission{}, queueEmpty, err
		}
		policy.FinalizeDefault(&sub, gw)
		newLease = ""
		completedAt = sql.NullString{
			String: formatTimestampUTC(*sub.CompletedAt),
			Valid:  true,
		}
	} else {
		if err := sub.TransitionTo(api.SubmissionRunning, "", recordedAt); err != nil {
			return api.Submission{}, queueEmpty, err
		}
		sub.Attempts++
	}

	newPayload, err := json.Marshal(sub)
	if err != nil {
		return api.Submission{}, queueEmpty, err
	}

	// Re-check status, attempt, and lease on the UPDATE. SQLite claims also
	// take the write lock at BEGIN (_txlock=immediate), and PostgreSQL holds
	// FOR UPDATE from the SELECT. The predicate is what makes a lost race
	// change no row if that lock is ever missing: a "completed" row must not
	// be written back to "running", and a lease renewed in between must not
	// be overwritten.
	res, err := tx.ExecContext(ctx, s.dialect(claimUpdateSQLite, claimUpdatePostgres),
		string(sub.Status), sub.Attempts, newLease, completedAt, string(newPayload), sub.ID, prevAttempts, s.leaseArg(now, 0),
	)
	if err != nil {
		return api.Submission{}, queueEmpty, err
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return api.Submission{}, queueEmpty, err
	}
	if rows == 0 {
		// Another worker changed the row first.
		return api.Submission{}, candidateSkipped, nil
	}
	if err := tx.Commit(); err != nil {
		return api.Submission{}, queueEmpty, err
	}
	if exhausted {
		// The row is marked failed now. The caller must not run it.
		return api.Submission{}, candidateSkipped, nil
	}
	return sub, candidateClaimed, nil
}

// timestampLayout has fixed-width 9-digit nanoseconds, so comparing two
// timestamps as strings in SQLite and PostgreSQL always matches their
// chronological order.
const timestampLayout = "2006-01-02T15:04:05.000000000Z"

// formatTimestampUTC formats a time in UTC with timestampLayout.
func formatTimestampUTC(t time.Time) string {
	return t.UTC().Format(timestampLayout)
}
