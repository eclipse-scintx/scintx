// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package e2e

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/eclipse-scintx/scintx/adapter"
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
		orch = gateway.NewOrchestratorWithAdapters(cfg, store, nil, adapters...)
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
