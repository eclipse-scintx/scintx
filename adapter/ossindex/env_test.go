// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package ossindex

import (
	"os"
	"path/filepath"
	"testing"
)

func TestConfigFromEnv(t *testing.T) {
	for _, tc := range []struct {
		name           string
		baseURL, token string
		wantConfigured bool
		wantAnonymous  bool
	}{
		{name: "nothing set leaves the adapter off"},
		{name: "a token turns the adapter on", token: "pat", wantConfigured: true},
		{name: "a token with a base URL is not anonymous", baseURL: "https://mirror.example", token: "pat", wantConfigured: true},
		{name: "a base URL alone turns on anonymous access", baseURL: "https://mirror.example", wantConfigured: true, wantAnonymous: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SCINTX_OSSINDEX_BASE_URL", tc.baseURL)
			t.Setenv("SCINTX_OSSINDEX_USERNAME", "dev@example.com")
			t.Setenv("SCINTX_OSSINDEX_TOKEN", tc.token)
			t.Setenv("SCINTX_OSSINDEX_TOKEN_FILE", "")

			cfg, ok, err := ConfigFromEnv()
			if err != nil {
				t.Fatalf("ConfigFromEnv() err = %v", err)
			}
			if ok != tc.wantConfigured || cfg.AllowAnonymous != tc.wantAnonymous {
				t.Fatalf("ConfigFromEnv() = (%+v, %v), want configured=%v anonymous=%v", cfg, ok, tc.wantConfigured, tc.wantAnonymous)
			}
			if ok && (cfg.BaseURL != tc.baseURL || cfg.Token != tc.token || cfg.Username != "dev@example.com") {
				t.Fatalf("ConfigFromEnv() = %+v, want the values of the environment", cfg)
			}
		})
	}

	t.Run("reads token from SCINTX_OSSINDEX_TOKEN_FILE", func(t *testing.T) {
		secretFile := filepath.Join(t.TempDir(), "ossindex.token")
		if err := os.WriteFile(secretFile, []byte("pat-from-file\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("SCINTX_OSSINDEX_BASE_URL", "")
		t.Setenv("SCINTX_OSSINDEX_USERNAME", "")
		t.Setenv("SCINTX_OSSINDEX_TOKEN", "")
		t.Setenv("SCINTX_OSSINDEX_TOKEN_FILE", secretFile)

		cfg, ok, err := ConfigFromEnv()
		if err != nil || !ok || cfg.Token != "pat-from-file" || cfg.AllowAnonymous {
			t.Fatalf("ConfigFromEnv() = (%+v, %v, %v), want configured with pat-from-file", cfg, ok, err)
		}
	})

	t.Run("fails closed when SCINTX_OSSINDEX_TOKEN_FILE is missing or empty", func(t *testing.T) {
		t.Setenv("SCINTX_OSSINDEX_TOKEN_FILE", filepath.Join(t.TempDir(), "missing.token"))
		if _, _, err := ConfigFromEnv(); err == nil {
			t.Fatal("expected error for missing SCINTX_OSSINDEX_TOKEN_FILE")
		}

		emptyFile := filepath.Join(t.TempDir(), "empty.token")
		if err := os.WriteFile(emptyFile, []byte(" \t\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("SCINTX_OSSINDEX_TOKEN_FILE", emptyFile)
		if _, _, err := ConfigFromEnv(); err == nil {
			t.Fatal("expected error for empty SCINTX_OSSINDEX_TOKEN_FILE")
		}
	})
}
