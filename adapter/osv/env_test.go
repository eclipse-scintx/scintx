// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package osv

import (
	"os"
	"path/filepath"
	"testing"
)

func TestConfigFromEnv(t *testing.T) {
	t.Run("defaults when nothing is set", func(t *testing.T) {
		t.Setenv("SCINTX_OSV_BASE_URL", "")
		t.Setenv("SCINTX_OSV_BEARER_TOKEN", "")
		t.Setenv("SCINTX_OSV_BEARER_TOKEN_FILE", "")

		cfg, err := ConfigFromEnv()
		if err != nil {
			t.Fatalf("ConfigFromEnv() err = %v", err)
		}
		if cfg.BaseURL != "" || cfg.BearerToken != "" || cfg.RequireAuth {
			t.Fatalf("ConfigFromEnv() = %+v, want empty default config", cfg)
		}
	})

	t.Run("reads base URL and bearer token from environment", func(t *testing.T) {
		t.Setenv("SCINTX_OSV_BASE_URL", " https://osv-mirror.example/api ")
		t.Setenv("SCINTX_OSV_BEARER_TOKEN", " mirror-token ")
		t.Setenv("SCINTX_OSV_BEARER_TOKEN_FILE", "")

		cfg, err := ConfigFromEnv()
		if err != nil {
			t.Fatalf("ConfigFromEnv() err = %v", err)
		}
		if cfg.BaseURL != "https://osv-mirror.example/api" || cfg.BearerToken != "mirror-token" || !cfg.RequireAuth {
			t.Fatalf("ConfigFromEnv() = %+v, want trimmed URL, token, and RequireAuth=true", cfg)
		}
	})

	t.Run("reads bearer token from *_FILE over environment variable", func(t *testing.T) {
		secretFile := filepath.Join(t.TempDir(), "osv.token")
		if err := os.WriteFile(secretFile, []byte("file-token\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("SCINTX_OSV_BASE_URL", "")
		t.Setenv("SCINTX_OSV_BEARER_TOKEN", "env-token")
		t.Setenv("SCINTX_OSV_BEARER_TOKEN_FILE", secretFile)

		cfg, err := ConfigFromEnv()
		if err != nil {
			t.Fatalf("ConfigFromEnv() err = %v", err)
		}
		if cfg.BearerToken != "file-token" || !cfg.RequireAuth {
			t.Fatalf("ConfigFromEnv() = %+v, want file-token", cfg)
		}
	})

	t.Run("fails closed when *_FILE is missing or empty", func(t *testing.T) {
		t.Setenv("SCINTX_OSV_BEARER_TOKEN_FILE", filepath.Join(t.TempDir(), "missing.token"))
		if _, err := ConfigFromEnv(); err == nil {
			t.Fatal("expected error for missing SCINTX_OSV_BEARER_TOKEN_FILE")
		}

		emptyFile := filepath.Join(t.TempDir(), "empty.token")
		if err := os.WriteFile(emptyFile, []byte("  \n"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("SCINTX_OSV_BEARER_TOKEN_FILE", emptyFile)
		if _, err := ConfigFromEnv(); err == nil {
			t.Fatal("expected error for empty SCINTX_OSV_BEARER_TOKEN_FILE")
		}
	})
}
