// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

// Package e2e verifies the Eclipse SCINTX gateway workflow:
// startup, liveness/readiness probes, valid artifact submission, status
// retrieval across persistent SQLite restarts, and validation failure.
package e2e

import (
	"bytes"
	"encoding/json"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/eclipse-scintx/scintx/api"
	"github.com/eclipse-scintx/scintx/internal/config"
)

// postJSON posts a JSON body to the gateway. The caller closes the body.
func postJSON(t *testing.T, g *testGateway, path, body string) *http.Response {
	t.Helper()
	resp, err := http.Post(g.url(path), "application/json", bytes.NewReader([]byte(body)))
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestGatewayE2E(t *testing.T) {
	cfg := config.Default()
	dsn := "file:" + filepath.ToSlash(filepath.Join(t.TempDir(), "e2e.db"))
	first := startGateway(t, cfg, dsn)

	t.Run("liveness and readiness probes answer 200", func(t *testing.T) {
		for _, endpoint := range []string{"/healthz", "/readyz"} {
			resp, err := http.Get(first.url(endpoint))
			if err != nil {
				t.Fatalf("GET %s: %v", endpoint, err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("GET %s status=%d, want 200", endpoint, resp.StatusCode)
			}
		}
	})

	var created api.Submission
	t.Run("a valid artifact is accepted", func(t *testing.T) {
		resp := postJSON(t, first, submissionsPath, `{"artifact":{"purl":"pkg:npm/lodash@4.17.20"}}`)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("POST %s status=%d, want 202", submissionsPath, resp.StatusCode)
		}
		if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
			t.Fatal(err)
		}
	})
	first.orch.Wait()

	// Restart the gateway on the same persistent SQLite database.
	first.stop()
	second := startGateway(t, cfg, dsn)

	t.Run("the completed status survives a restart", func(t *testing.T) {
		resp, err := http.Get(second.url(submissionsPath + "/" + created.ID))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var polled api.Submission
		if err := json.NewDecoder(resp.Body).Decode(&polled); err != nil {
			t.Fatal(err)
		}
		if polled.Status != api.SubmissionCompleted {
			t.Fatalf("status=%q, want completed", polled.Status)
		}
	})

	t.Run("an invalid PURL is refused with 422", func(t *testing.T) {
		resp := postJSON(t, second, submissionsPath, `{"artifact":{"purl":"invalid-purl"}}`)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusUnprocessableEntity {
			t.Fatalf("expected 422 on invalid purl, got %d", resp.StatusCode)
		}
	})
}
