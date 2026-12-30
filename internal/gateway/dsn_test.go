// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package gateway

import (
	"context"
	"database/sql/driver"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestIsPostgresDSN(t *testing.T) {
	for _, tc := range []struct {
		name string
		dsn  string
		want bool
	}{
		{"postgres URL", "postgres://user:pw@localhost:5432/scintx", true},
		{"postgresql URL in upper case", "POSTGRESQL://localhost/scintx", true},
		{"keyword/value style", "host=db user=scintx password=secret dbname=scintx", true},
		{"keyword/value style with leading spaces", "  dbname=scintx sslmode=disable", true},
		{"SQLite file URL", "file:data/scintx.db", false},
		{"plain SQLite path", "data/scintx.db", false},
		{"file: always means SQLite, even with a keyword in the name", "file:/data/my host=1.db", false},
		{"Windows path with a keyword in the name", `C:\data\host=1.db`, false},
		{"SQLite file URL with a query string", "file:data/scintx.db?_pragma=busy_timeout(1)&mode=rwc", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := isPostgresDSN(tc.dsn); got != tc.want {
				t.Errorf("isPostgresDSN(%q) = %v, want %v", tc.dsn, got, tc.want)
			}
		})
	}
}

func TestSQLiteDSNWithPragmas(t *testing.T) {
	t.Run("our pragmas follow the file name", func(t *testing.T) {
		plain := sqliteDSNWithPragmas("file:data/scintx.db")
		if !strings.HasPrefix(plain, "file:data/scintx.db?_txlock=immediate&_pragma=busy_timeout(5000)") {
			t.Fatalf("unexpected DSN: %s", plain)
		}
	})
	t.Run("the operator's own pragma goes last, so it wins", func(t *testing.T) {
		custom := sqliteDSNWithPragmas("file:data/scintx.db?_pragma=busy_timeout(1)")
		if !strings.HasSuffix(custom, "&_pragma=busy_timeout(1)") || strings.Count(custom, "?") != 1 {
			t.Fatalf("unexpected DSN: %s", custom)
		}
	})
}

// TestSQLitePragmasApplyToEveryConnection throws the first connection away
// and checks that a brand-new one still has the pragmas.
func TestSQLitePragmasApplyToEveryConnection(t *testing.T) {
	store, err := OpenSQLStore("file:" + filepath.ToSlash(filepath.Join(t.TempDir(), "pragma.db")))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()

	// Returning driver.ErrBadConn from Raw makes database/sql discard the connection.
	conn, err := store.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Raw(func(any) error { return driver.ErrBadConn })
	_ = conn.Close()

	// SQLite reports synchronous as a number. 1 is NORMAL.
	const synchronousNormal = "1"
	want := map[string]string{
		"busy_timeout": strconv.Itoa(sqliteBusyTimeoutMillis),
		"journal_mode": "wal",
		"synchronous":  synchronousNormal,
	}
	for pragma, expected := range want {
		var got string
		if err := store.db.QueryRowContext(ctx, "PRAGMA "+pragma).Scan(&got); err != nil {
			t.Fatalf("PRAGMA %s: %v", pragma, err)
		}
		if got != expected {
			t.Errorf("PRAGMA %s = %q on a new connection, want %q", pragma, got, expected)
		}
	}
}

// TestSQLiteClaimQueryUsesQueueIndex checks the query plan of the claim
// query. A claim that sorts the whole backlog shows up in the plan as
// "USE TEMP B-TREE FOR ORDER BY".
func TestSQLiteClaimQueryUsesQueueIndex(t *testing.T) {
	store, err := OpenSQLStore("file:" + filepath.ToSlash(filepath.Join(t.TempDir(), "plan.db")))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	const (
		now      = "2026-01-01T00:00:00.000000000Z"
		newLease = "2026-01-01T00:01:00.000000000Z"
	)
	rows, err := store.db.QueryContext(context.Background(), "EXPLAIN QUERY PLAN "+findClaimableSQLite, newLease, now)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan strings.Builder
	for rows.Next() {
		var id, parent, notUsed int
		var detail string
		if err := rows.Scan(&id, &parent, &notUsed, &detail); err != nil {
			t.Fatal(err)
		}
		plan.WriteString(detail + "\n")
	}
	if !strings.Contains(plan.String(), "idx_submissions_queue") || strings.Contains(plan.String(), "TEMP B-TREE") {
		t.Fatalf("claim query does not read idx_submissions_queue in order:\n%s", plan.String())
	}
}
