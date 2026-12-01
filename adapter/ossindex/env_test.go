// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package ossindex

import "testing"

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

			cfg, ok := ConfigFromEnv()
			if ok != tc.wantConfigured || cfg.AllowAnonymous != tc.wantAnonymous {
				t.Fatalf("ConfigFromEnv() = (%+v, %v), want configured=%v anonymous=%v", cfg, ok, tc.wantConfigured, tc.wantAnonymous)
			}
			if ok && (cfg.BaseURL != tc.baseURL || cfg.Token != tc.token || cfg.Username != "dev@example.com") {
				t.Fatalf("ConfigFromEnv() = %+v, want the values of the environment", cfg)
			}
		})
	}
}
