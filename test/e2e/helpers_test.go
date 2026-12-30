// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/eclipse-scintx/scintx/adapter"
	"github.com/eclipse-scintx/scintx/adapter/ossindex"
	"github.com/eclipse-scintx/scintx/adapter/osv"
	"github.com/eclipse-scintx/scintx/api"
	"github.com/eclipse-scintx/scintx/internal/config"
	"github.com/eclipse-scintx/scintx/internal/gateway"
	"github.com/eclipse-scintx/scintx/internal/server"
)

// submissionsPath is the endpoint that accepts and reports submissions.
const submissionsPath = "/v1/submissions"

// succeedingHook stands in for a provider adapter that always finishes. With
// no hook a submission fails closed, so tests and benchmarks that expect the
// "completed" path install it.
func succeedingHook(context.Context, api.Submission) error { return nil }

// testGateway is one running gateway: a store, its workers, and an HTTP
// server in front of them.
type testGateway struct {
	store    gateway.Store
	orch     *gateway.Orchestrator
	server   *httptest.Server
	stopOnce sync.Once
}

// startGateway opens the store behind dsn and starts a gateway on it. The
// gateway is stopped when the test ends. A test that restarts the gateway
// calls stop itself before it starts the next one.
func startGateway(tb testing.TB, cfg *config.Config, dsn string, adapters ...adapter.ProviderAdapter) *testGateway {
	tb.Helper()
	store, err := gateway.OpenStore(dsn)
	if err != nil {
		tb.Fatal(err)
	}
	var orch *gateway.Orchestrator
	if len(adapters) > 0 {
		orch = gateway.NewOrchestratorWithAdapters(cfg, store, nil, nil, adapters...)
	} else {
		orch = gateway.NewOrchestratorWithExecutor(cfg, store, nil, succeedingHook)
	}
	g := &testGateway{
		store:  store,
		orch:   orch,
		server: httptest.NewServer(server.New(cfg, store, orch).Routes()),
	}
	tb.Cleanup(g.stop)
	return g
}

// url returns the full URL of a gateway path such as "/healthz".
func (g *testGateway) url(path string) string { return g.server.URL + path }

// stop shuts the gateway down: first the HTTP server, then the workers, then
// the store. It is safe to call more than once.
func (g *testGateway) stop() {
	g.stopOnce.Do(func() {
		g.server.Close()
		g.orch.Shutdown()
		_ = g.store.Close()
	})
}

// newKeepAliveClient returns a client that keeps many idle connections to
// the gateway open, so a parallel benchmark does not open one per request.
func newKeepAliveClient(g *testGateway) *http.Client {
	c := g.server.Client()
	if tr, ok := c.Transport.(*http.Transport); ok {
		tr = tr.Clone()
		tr.MaxIdleConns = 128
		tr.MaxIdleConnsPerHost = 128
		c.Transport = tr
	}
	return c
}

// startReferenceGateway starts a gateway whose OSV and OSS Index adapters
// talk to upstream. The recorded fixture handler is the usual upstream.
func startReferenceGateway(t *testing.T, upstream http.Handler) *testGateway {
	t.Helper()
	srv := httptest.NewServer(upstream)
	t.Cleanup(srv.Close)
	osvAd := osv.NewAdapter(osv.Config{BaseURL: srv.URL}, srv.Client())
	ossAd := ossindex.NewAdapter(ossindex.Config{BaseURL: srv.URL, Token: "e2e-pat"}, srv.Client())
	cfg := config.Default()
	dsn := "file:" + filepath.ToSlash(filepath.Join(t.TempDir(), "e2e.db"))
	return startGateway(t, cfg, dsn, osvAd, ossAd)
}

func decodeJSON(t *testing.T, resp *http.Response, dest any) {
	t.Helper()
	defer resp.Body.Close()
	if err := json.NewDecoder(resp.Body).Decode(dest); err != nil {
		t.Fatal(err)
	}
}

func submitJSON(t *testing.T, g *testGateway, body string) api.Submission {
	t.Helper()
	resp, err := http.Post(g.url(submissionsPath), "application/json", bytes.NewReader([]byte(body)))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusAccepted {
		defer resp.Body.Close()
		t.Fatalf("POST %s status=%d, want 202", submissionsPath, resp.StatusCode)
	}
	var created api.Submission
	decodeJSON(t, resp, &created)
	return created
}

func getSubmission(t *testing.T, g *testGateway, id string) api.Submission {
	t.Helper()
	resp, err := http.Get(g.url(submissionsPath + "/" + id))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		defer resp.Body.Close()
		t.Fatalf("GET %s/%s status=%d, want 200", submissionsPath, id, resp.StatusCode)
	}
	var sub api.Submission
	decodeJSON(t, resp, &sub)
	return sub
}

func getPolicyReport(t *testing.T, g *testGateway, id string) (int, api.PolicyReport) {
	t.Helper()
	resp, err := http.Get(g.url(submissionsPath + "/" + id + "/policy-report"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, api.PolicyReport{}
	}
	var report api.PolicyReport
	if err := json.NewDecoder(resp.Body).Decode(&report); err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, report
}

// workflowWaitTimeout is how long an e2e test waits for a submission to
// finish. Fixture scans finish in well under a second; the bound is for a
// loaded CI runner.
const workflowWaitTimeout = 10 * time.Second

func isTerminal(status api.SubmissionStatus) bool {
	switch status {
	case api.SubmissionCompleted, api.SubmissionPartial, api.SubmissionFailed:
		return true
	default:
		return false
	}
}

// waitForTerminal polls GET /v1/submissions/{id} until the submission ends.
func waitForTerminal(t *testing.T, g *testGateway, id string) api.Submission {
	t.Helper()
	deadline := time.Now().Add(workflowWaitTimeout)
	var last api.Submission
	for time.Now().Before(deadline) {
		last = getSubmission(t, g, id)
		if isTerminal(last.Status) {
			return last
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("submission %s still %q after %s", id, last.Status, workflowWaitTimeout)
	return api.Submission{}
}
