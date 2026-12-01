// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package ossindex

import "os"

// ConfigFromEnv reads the adapter configuration from the environment
// variables SCINTX_OSSINDEX_BASE_URL, SCINTX_OSSINDEX_USERNAME, and
// SCINTX_OSSINDEX_TOKEN. It reports false when neither a token nor a base
// URL is set. The adapter is then not configured and must not be registered.
//
// A base URL without a token turns on anonymous access. That is the setup of
// a mirror that needs no credentials.
func ConfigFromEnv() (Config, bool) {
	cfg := Config{
		BaseURL:  os.Getenv("SCINTX_OSSINDEX_BASE_URL"),
		Username: os.Getenv("SCINTX_OSSINDEX_USERNAME"),
		Token:    os.Getenv("SCINTX_OSSINDEX_TOKEN"),
	}
	if !cfg.HasCredentials() && cfg.BaseURL == "" {
		return Config{}, false
	}
	cfg.AllowAnonymous = !cfg.HasCredentials()
	return cfg, true
}
