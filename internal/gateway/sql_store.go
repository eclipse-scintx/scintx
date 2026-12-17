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

	// Register pure-Go PostgreSQL and SQLite database/sql drivers.
	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"

	"github.com/eclipse-scintx/scintx/api"
	"github.com/eclipse-scintx/scintx/internal/policy"
)

// SQLStore persists submissions in SQLite or PostgreSQL via database/sql and
// implements lease-based work claiming and attempt fencing.
type SQLStore struct {
	db       *sql.DB
	postgres bool
}

// OpenSQLStore opens a SQLite or PostgreSQL database connection, configures
// high-throughput WAL/pooling settings, and initializes the schema.
func OpenSQLStore(dsn string) (*SQLStore, error) {
	isPostgres := isPostgresDSN(dsn)
	driver := "sqlite"
	if isPostgres {
		driver = "pgx"
	} else {
		if err := ensureSQLiteDir(dsn); err != nil {
			return nil, err
		}
		// Put the pragmas in the DSN so every connection gets them.
		dsn = sqliteDSNWithPragmas(dsn)
	}
	db, err := sql.Open(driver, dsn)
	if err != nil {
		return nil, fmt.Errorf("open %s database: %w", driver, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping %s database: %w", driver, err)
	}
	if !isPostgres {
		// SQLite allows one writer at a time, so one connection is enough.
		//
		// SQLite is supported for ONE gateway process only. Several gateway
		// instances must share a PostgreSQL database instead (see the README).
		db.SetMaxOpenConns(1)
	} else {
		db.SetMaxOpenConns(32)
		db.SetMaxIdleConns(16)
	}
	if _, err := db.ExecContext(ctx, createSubmissionsTableSQL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("initialize submissions schema: %w", err)
	}
	return &SQLStore{db: db, postgres: isPostgres}, nil
}

// dialect returns the statement for the database this store talks to.
func (s *SQLStore) dialect(sqlite, postgres string) string {
	if s.postgres {
		return postgres
	}
	return sqlite
}

// Keep the public document layout so existing rows remain readable.
type storedSubmission struct {
	api.Submission
	Snapshot *api.PolicyDefinition `json:"policySnapshot,omitempty"`
}

func encodeSubmission(sub api.Submission) ([]byte, error) {
	// Terminal rows already contain the immutable result.
	if sub.Status.IsTerminal() {
		sub.PolicySnapshot = nil
	}
	return json.Marshal(storedSubmission{Submission: sub, Snapshot: sub.PolicySnapshot})
}

func decodeSubmission(payload string) (api.Submission, error) {
	var row storedSubmission
	if err := json.Unmarshal([]byte(payload), &row); err != nil {
		return api.Submission{}, err
	}
	if def := row.Snapshot; def != nil {
		if row.Policy == nil || row.Policy.ID != def.ID || row.Policy.Version != def.Version {
			return api.Submission{}, errors.New("stored policy differs from the accepted reference")
		}
		// Reconstruct the parsed deadline, which is omitted from JSON.
		if err := policy.Validate(def); err != nil {
			return api.Submission{}, fmt.Errorf("stored policy: %w", err)
		}
		row.PolicySnapshot = def
	}
	return row.Submission, nil
}

// PutSubmission persists a new submission or applies a fenced state transition.
// To maximize throughput, initial "accepted" creation uses a single direct
// INSERT statement, and state transitions use a single atomic UPDATE guarded by
// both the attempt fencing token and allowed source states.
func (s *SQLStore) PutSubmission(ctx context.Context, sub api.Submission) error {
	if !sub.Status.IsValid() {
		return fmt.Errorf("invalid submission status %q", sub.Status)
	}
	if !sub.Reason.ValidFor(sub.Status) {
		return fmt.Errorf("invalid submission reason %q for status %q", sub.Reason, sub.Status)
	}
	payload, err := encodeSubmission(sub)
	if err != nil {
		return fmt.Errorf("marshal submission %s: %w", sub.ID, err)
	}
	var completedAt sql.NullString
	if sub.CompletedAt != nil {
		completedAt = sql.NullString{String: formatTimestampUTC(*sub.CompletedAt), Valid: true}
	}

	if sub.Status == api.SubmissionAccepted && sub.Attempts == 0 {
		return s.insertAccepted(ctx, sub, completedAt, string(payload))
	}
	// "accepted" is only ever the first state. A submission that has been
	// claimed (attempts > 0) must never go back to it. Without this check the
	// generic UPDATE below would move a running row back to "accepted", which
	// the state machine forbids and which MemoryStore refuses.
	if sub.Status == api.SubmissionAccepted {
		return fmt.Errorf("invalid submission state transition for %s: a claimed submission cannot return to %q", sub.ID, sub.Status)
	}

	return s.execFencedTransition(ctx, sub, completedAt, string(payload))
}

// insertAccepted and execFencedTransition are in sql_transition.go.

// GetSubmission retrieves a submission record by ID from SQLite or PostgreSQL.
func (s *SQLStore) GetSubmission(ctx context.Context, id string) (api.Submission, bool, error) {
	query := s.dialect(`SELECT payload_json FROM submissions WHERE id = ?`, `SELECT payload_json FROM submissions WHERE id = $1`)
	var payload string
	if err := s.db.QueryRowContext(ctx, query, id).Scan(&payload); errors.Is(err, sql.ErrNoRows) {
		return api.Submission{}, false, nil
	} else if err != nil {
		return api.Submission{}, false, err
	}
	sub, err := decodeSubmission(payload)
	if err != nil {
		return api.Submission{}, false, fmt.Errorf("unmarshal submission %s: %w", id, err)
	}
	return sub, true, nil
}

// Ping checks connectivity to the SQL database.
func (s *SQLStore) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

// Close closes the underlying sql.DB pool.
func (s *SQLStore) Close() error { return s.db.Close() }
