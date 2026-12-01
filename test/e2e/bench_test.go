// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package e2e

import (
	"bytes"
	"io"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/eclipse-scintx/scintx/internal/config"
)

// benchWorkers is the worker pool size of every benchmark gateway.
const benchWorkers = 8

// benchPayload is the submission that every benchmark request posts.
var benchPayload = []byte(`{"artifact":{"purl":"pkg:npm/lodash@4.17.20"}}`)

// startBenchGateway starts a gateway with benchWorkers workers on dsn.
func startBenchGateway(b *testing.B, dsn string) *testGateway {
	b.Helper()
	cfg := config.Default()
	cfg.Gateway.Workers = benchWorkers
	return startGateway(b, cfg, dsn)
}

// sqliteBenchDSN returns the DSN of a fresh on-disk SQLite database.
func sqliteBenchDSN(b *testing.B, fileName string) string {
	b.Helper()
	return "file:" + filepath.ToSlash(filepath.Join(b.TempDir(), fileName))
}

// postSubmission posts benchPayload and returns the response status.
func postSubmission(client *http.Client, g *testGateway) (int, error) {
	resp, err := client.Post(g.url(submissionsPath), "application/json", bytes.NewReader(benchPayload))
	if err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode, nil
}

// BenchmarkHTTPSQLiteSequential measures end-to-end HTTP POST /v1/submissions
// and worker completion throughput against on-disk SQLite from a single client.
func BenchmarkHTTPSQLiteSequential(b *testing.B) {
	g := startBenchGateway(b, sqliteBenchDSN(b, "bench-seq.db"))
	client := newKeepAliveClient(g)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		status, err := postSubmission(client, g)
		if err != nil {
			b.Fatal(err)
		}
		if status != http.StatusAccepted {
			b.Fatalf("status=%d, want 202", status)
		}
	}
	g.orch.Wait()
}

// BenchmarkHTTPSQLiteParallel measures concurrent multi-client HTTP submission,
// worker execution, and status verification against on-disk SQLite.
func BenchmarkHTTPSQLiteParallel(b *testing.B) {
	g := startBenchGateway(b, sqliteBenchDSN(b, "bench-par.db"))
	client := newKeepAliveClient(g)

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			status, err := postSubmission(client, g)
			if err != nil {
				b.Error(err)
				return
			}
			if status != http.StatusAccepted {
				b.Errorf("status=%d, want 202", status)
				return
			}
		}
	})
	g.orch.Wait()
}

// BenchmarkHTTPMemoryParallel measures raw HTTP + worker pool throughput using
// the in-memory store over keep-alive HTTP connections.
func BenchmarkHTTPMemoryParallel(b *testing.B) {
	g := startBenchGateway(b, "memory")
	client := newKeepAliveClient(g)

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := postSubmission(client, g); err != nil {
				b.Error(err)
				return
			}
		}
	})
	g.orch.Wait()
}
