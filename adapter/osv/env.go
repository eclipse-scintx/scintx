// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package osv

import (
	"os"
	"strings"

	"github.com/eclipse-scintx/scintx/adapter"
)

// ConfigFromEnv reads the OSV adapter configuration from SCINTX_OSV_BASE_URL
// and SCINTX_OSV_BEARER_TOKEN (or SCINTX_OSV_BEARER_TOKEN_FILE).
func ConfigFromEnv() (Config, error) {
	token, err := adapter.ResolveSecretEnv("SCINTX_OSV_BEARER_TOKEN")
	if err != nil {
		return Config{}, err
	}
	return Config{
		BaseURL:     strings.TrimSpace(os.Getenv("SCINTX_OSV_BASE_URL")),
		BearerToken: token,
		RequireAuth: token != "",
	}, nil
}
