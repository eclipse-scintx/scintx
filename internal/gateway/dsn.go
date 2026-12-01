// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package gateway

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// This file holds the helpers that inspect and prepare a storage DSN.

// postgresKeywordDSN matches the PostgreSQL keyword/value DSN style, for
// example "host=db user=scintx password=secret dbname=scintx".
var postgresKeywordDSN = regexp.MustCompile(`(^|\s)(host|hostaddr|port|dbname|user|password|sslmode|service)\s*=`)

// isPostgresDSN reports whether dsn points at PostgreSQL.
//
// It accepts the URL style ("postgres://...") and the keyword/value style.
// A keyword/value DSN must not be treated as a SQLite file name. That would
// create a file whose name contains the database password.
func isPostgresDSN(dsn string) bool {
	lower := strings.ToLower(strings.TrimSpace(dsn))
	if strings.HasPrefix(lower, "postgres://") || strings.HasPrefix(lower, "postgresql://") {
		return true
	}
	// An explicit "file:" prefix always means SQLite, whatever the name holds.
	if strings.HasPrefix(lower, "file:") {
		return false
	}
	return postgresKeywordDSN.MatchString(lower)
}

// DescribeStorage reports the storage driver and a location that is safe to
// log. The location has no username, password, or query string: a DSN can
// hold a database password, and a startup log is often collected and shared.
func DescribeStorage(dsn string) (driver, location string) {
	trimmed := strings.TrimSpace(dsn)
	switch {
	case strings.EqualFold(trimmed, "memory") || trimmed == ":memory:":
		return "memory", ""
	case isPostgresDSN(trimmed):
		return "postgres", postgresLocation(trimmed)
	default:
		return "sqlite", sqliteLocation(trimmed)
	}
}

func postgresLocation(dsn string) string {
	u, err := url.Parse(dsn)
	if err == nil && u.Host != "" {
		db := strings.Trim(u.Path, "/")
		if db == "" {
			return u.Host
		}
		return u.Host + "/" + db
	}
	host, port, dbname := "", "", ""
	for _, field := range strings.Fields(dsn) {
		key, val, ok := strings.Cut(field, "=")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "host", "hostaddr":
			if host == "" {
				host = val
			}
		case "port":
			port = val
		case "dbname":
			dbname = val
		}
	}
	if host == "" {
		return dbname
	}
	loc := host
	if port != "" {
		loc += ":" + port
	}
	if dbname != "" {
		loc += "/" + dbname
	}
	return loc
}

func sqliteLocation(dsn string) string {
	dsn = strings.TrimSpace(dsn)
	if i := strings.IndexByte(dsn, '?'); i >= 0 {
		dsn = dsn[:i]
	}
	return dsn
}

const (
	// sqliteBusyTimeoutMillis is how long a statement waits for a lock that
	// another connection holds before it fails with SQLITE_BUSY.
	sqliteBusyTimeoutMillis = 5000
	// sqliteCacheSizeKiB is the page cache size. The pragma takes it as a
	// negative number, which SQLite reads as KiB and not as pages.
	sqliteCacheSizeKiB = 32000
)

// sqlitePragmaQuery configures WAL mode with synchronous=NORMAL, the busy
// timeout, in-memory temp tables, and the page cache size.
//
// WAL with synchronous=NORMAL is much faster than the default and can never
// corrupt the database. It survives a crash or restart of the gateway process
// with nothing lost. The one trade-off: if the whole machine loses power, the
// last few committed writes may be rolled back.
// _txlock=immediate makes BEGIN take the write lock at the start of the
// transaction. Claim reads a row and then updates it. With the default
// deferred lock, another process can commit a "completed" write between
// those two statements. Immediate locking closes that window. The claim
// UPDATE also rechecks status and lease, so a lost race changes no row.
var sqlitePragmaQuery = fmt.Sprintf("_txlock=immediate"+
	"&_pragma=busy_timeout(%d)"+
	"&_pragma=journal_mode(WAL)"+
	"&_pragma=synchronous(NORMAL)"+
	"&_pragma=temp_store(MEMORY)"+
	"&_pragma=cache_size(-%d)",
	sqliteBusyTimeoutMillis, sqliteCacheSizeKiB)

// sqliteDSNWithPragmas adds the pragmas above to dsn as "_pragma" query
// parameters. The SQLite driver then runs them on EVERY new connection.
//
// Most pragmas only last for one connection. A single Exec after opening
// is not enough: if database/sql ever replaces the connection, the busy
// timeout and the other settings would be silently lost.
//
// Our pragmas go first and the caller's own query string goes last, so a
// "_pragma" the operator sets in the DSN still wins.
func sqliteDSNWithPragmas(dsn string) string {
	base, query, _ := strings.Cut(strings.TrimSpace(dsn), "?")
	out := base + "?" + sqlitePragmaQuery
	if query != "" {
		out += "&" + query
	}
	return out
}

// ensureSQLiteDir creates the parent directory of a SQLite database file so
// a fresh install can start without a manual mkdir.
func ensureSQLiteDir(dsn string) error {
	path := strings.TrimPrefix(strings.TrimSpace(dsn), "file:")
	if idx := strings.IndexByte(path, '?'); idx >= 0 {
		path = path[:idx]
	}
	if path == "" || path == ":memory:" {
		return nil
	}
	dir := filepath.Dir(path)
	if dir == "." || dir == "" {
		return nil
	}
	// The path comes from the storage DSN, which the operator sets in the
	// configuration. No request can change it.
	return os.MkdirAll(dir, 0o750) //nolint:gosec // G703: trusted path, see above.
}
