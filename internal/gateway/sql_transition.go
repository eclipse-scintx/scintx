// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package gateway

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/eclipse-scintx/scintx/api"
)

// This file holds the statements behind SQLStore.PutSubmission.

// A new submission starts as "accepted", with no attempts and no lease.
const (
	insertAcceptedSQLite   = `INSERT INTO submissions (id, status, attempts, lease_until, accepted_at, completed_at, payload_json) VALUES (?, ?, 0, '', ?, ?, ?)`
	insertAcceptedPostgres = `INSERT INTO submissions (id, status, attempts, lease_until, accepted_at, completed_at, payload_json) VALUES ($1, $2, 0, '', $3, $4, $5)`
)

// The fenced state transitions. Each one only touches a row at the given
// attempt, and only from a status the state machine allows.
const (
	// "completed" and "partial" are only valid from "running". They clear
	// the lease.
	finishRunningSQLite   = `UPDATE submissions SET status = ?, attempts = ?, lease_until = '', completed_at = ?, payload_json = ? WHERE id = ? AND attempts = ? AND status = 'running'`
	finishRunningPostgres = `UPDATE submissions SET status = $1, attempts = $2, lease_until = '', completed_at = $3, payload_json = $4 WHERE id = $5 AND attempts = $6 AND status = 'running'`

	// "failed" is valid from "accepted" or "running". It clears the lease.
	failActiveSQLite   = `UPDATE submissions SET status = ?, attempts = ?, lease_until = '', completed_at = ?, payload_json = ? WHERE id = ? AND attempts = ? AND status IN ('accepted', 'running')`
	failActivePostgres = `UPDATE submissions SET status = $1, attempts = $2, lease_until = '', completed_at = $3, payload_json = $4 WHERE id = $5 AND attempts = $6 AND status IN ('accepted', 'running')`

	// "running" is valid from "accepted" or "running". It keeps the lease.
	updateActiveSQLite   = `UPDATE submissions SET status = ?, attempts = ?, completed_at = ?, payload_json = ? WHERE id = ? AND attempts = ? AND status IN ('accepted', 'running')`
	updateActivePostgres = `UPDATE submissions SET status = $1, attempts = $2, completed_at = $3, payload_json = $4 WHERE id = $5 AND attempts = $6 AND status IN ('accepted', 'running')`
)

// insertAccepted stores a brand-new submission with one INSERT. A duplicate
// ID fails on the primary key.
func (s *SQLStore) insertAccepted(ctx context.Context, sub api.Submission, completedAt sql.NullString, payload string) error {
	query := s.dialect(insertAcceptedSQLite, insertAcceptedPostgres)
	_, err := s.db.ExecContext(ctx, query, sub.ID, string(sub.Status), formatTimestampUTC(sub.AcceptedAt), completedAt, payload)
	return err
}

// execFencedTransition applies a state transition with one UPDATE. If it
// changed no row, diagnoseTransitionFailure says why.
func (s *SQLStore) execFencedTransition(ctx context.Context, sub api.Submission, completedAt sql.NullString, payload string) error {
	var query string
	switch sub.Status {
	case api.SubmissionCompleted, api.SubmissionPartial:
		query = s.dialect(finishRunningSQLite, finishRunningPostgres)
	case api.SubmissionFailed:
		query = s.dialect(failActiveSQLite, failActivePostgres)
	default:
		query = s.dialect(updateActiveSQLite, updateActivePostgres)
	}
	res, err := s.db.ExecContext(ctx, query, string(sub.Status), sub.Attempts, completedAt, payload, sub.ID, sub.Attempts)
	if err != nil {
		return err
	}
	if rows, err := res.RowsAffected(); err != nil {
		return err
	} else if rows == 1 {
		return nil
	}
	return s.diagnoseTransitionFailure(ctx, sub)
}

func (s *SQLStore) diagnoseTransitionFailure(ctx context.Context, sub api.Submission) error {
	query := s.dialect(`SELECT status, attempts FROM submissions WHERE id = ?`, `SELECT status, attempts FROM submissions WHERE id = $1`)
	var currentStatusStr string
	var currentAttempts int
	err := s.db.QueryRowContext(ctx, query, sub.ID).Scan(&currentStatusStr, &currentAttempts)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err == nil && currentAttempts != sub.Attempts {
		return fmt.Errorf("%w: submission %s is at attempt %d, got %d", ErrStaleAttempt, sub.ID, currentAttempts, sub.Attempts)
	}
	return fmt.Errorf("invalid submission state transition for %s: %q -> %q", sub.ID, currentStatusStr, sub.Status)
}
