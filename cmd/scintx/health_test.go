// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package main

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/eclipse-scintx/scintx/adapter"
	"github.com/eclipse-scintx/scintx/adapter/osv"
	"github.com/eclipse-scintx/scintx/internal/config"
)

// TestReadyzURL checks how the listen address becomes the probe URL.
// Wildcard bind addresses cannot be dialed, so they must become 127.0.0.1.
func TestReadyzURL(t *testing.T) {
	tests := []struct {
		name string
		addr string
		want string
	}{
		{"empty uses the default port", "", "http://127.0.0.1:8080/readyz"},
		{"only a port", ":9090", "http://127.0.0.1:9090/readyz"},
		{"ipv4 wildcard", "0.0.0.0:8080", "http://127.0.0.1:8080/readyz"},
		{"ipv6 wildcard", "[::]:8080", "http://127.0.0.1:8080/readyz"},
		{"specific host is kept", "10.1.2.3:8080", "http://10.1.2.3:8080/readyz"},
		{"name is kept", "localhost:8080", "http://localhost:8080/readyz"},
		{"spaces are trimmed", "  :7070  ", "http://127.0.0.1:7070/readyz"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := readyzURL(tt.addr); got != tt.want {
				t.Fatalf("readyzURL(%q) = %q, want %q", tt.addr, got, tt.want)
			}
		})
	}
}

// TestRunHealth runs the probe against a fake server. A 200 passes. Any
// other status must be an error, so the container is marked unhealthy.
func TestRunHealth(t *testing.T) {
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer ok.Close()
	if err := runHealth([]string{ok.URL + "/readyz"}); err != nil {
		t.Fatalf("expected a healthy result, got %v", err)
	}

	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer down.Close()
	if err := runHealth([]string{down.URL + "/readyz"}); err == nil {
		t.Fatal("expected an error for HTTP 503")
	}
}

type stubContentAdapter struct{ maxBytes int64 }

func (a stubContentAdapter) Descriptor() adapter.AdapterDescriptor {
	return adapter.AdapterDescriptor{
		Slug: "stub-content",
		SupportedInputs: adapter.SupportedInputs{
			Types:           []adapter.ArtifactInputType{adapter.InputTypeContent},
			MaxContentBytes: a.maxBytes,
		},
	}
}
func (stubContentAdapter) CheckAvailability(context.Context) adapter.AvailabilityStatus {
	return adapter.AvailabilityStatus{Available: true}
}
func (stubContentAdapter) Evaluate(context.Context, adapter.EvaluationRequest) (*adapter.EvaluationResult, error) {
	return nil, nil
}

func TestWarnAboutUploadLimit(t *testing.T) {
	captureLogs := func(fn func()) string {
		var buf bytes.Buffer
		prev := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
		defer slog.SetDefault(prev)
		fn()
		return buf.String()
	}

	t.Run("default 64 MiB logs no upload limit warnings", func(t *testing.T) {
		cfg := config.Default()
		logs := captureLogs(func() {
			warnAboutUploadLimit(cfg, []adapter.ProviderAdapter{osv.NewAdapter(osv.Config{}, nil)})
		})
		if logs != "" {
			t.Fatalf("expected no warnings on default maxContentBytes, got %q", logs)
		}
	})

	t.Run("1 GiB with PURL-only adapter warns about disk budget, proxy timeout, and missing content adapter", func(t *testing.T) {
		cfg := config.Default()
		cfg.Gateway.MaxContentBytes = 1 << 30
		cfg.Gateway.Workers = 4
		logs := captureLogs(func() {
			warnAboutUploadLimit(cfg, []adapter.ProviderAdapter{osv.NewAdapter(osv.Config{}, nil)})
		})
		for _, want := range []string{
			"activeBlobBudgetBytes=21474836480",
			"uploadReadTimeout=16m0s",
			"no configured provider adapter supports content uploads",
		} {
			if !strings.Contains(logs, want) {
				t.Fatalf("expected startup log to contain %q, got:\n%s", want, logs)
			}
		}
	})

	t.Run("gateway limit above content adapter limit warns about adapter cap", func(t *testing.T) {
		cfg := config.Default()
		cfg.Gateway.MaxContentBytes = 1 << 30
		logs := captureLogs(func() {
			warnAboutUploadLimit(cfg, []adapter.ProviderAdapter{stubContentAdapter{maxBytes: 100 << 20}})
		})
		if !strings.Contains(logs, "maxContentBytes exceeds provider adapter limit") || !strings.Contains(logs, "provider=stub-content") {
			t.Fatalf("expected adapter limit warning, got:\n%s", logs)
		}
		if strings.Contains(logs, "no configured provider adapter supports content uploads") {
			t.Fatalf("unexpected missing content adapter warning when one is present:\n%s", logs)
		}
	})
}
