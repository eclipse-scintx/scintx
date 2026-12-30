// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package adapter

import (
	"fmt"
	"os"
	"strings"
)

// ResolveSecretEnv reads a secret from the file named in <envName>_FILE when
// set, or from <envName> otherwise. A configured secret file that cannot be
// read or is empty after trimming whitespace returns an error so the caller
// fails closed at startup.
func ResolveSecretEnv(envName string) (string, error) {
	fileEnv := envName + "_FILE"
	if filePath := strings.TrimSpace(os.Getenv(fileEnv)); filePath != "" {
		// The operator sets this path in a *_FILE variable. No request can.
		data, err := os.ReadFile(filePath) //nolint:gosec // G703: trusted path, see above.
		if err != nil {
			return "", fmt.Errorf("read secret file %s=%q: %w", fileEnv, filePath, err)
		}
		secret := strings.TrimSpace(string(data))
		if secret == "" {
			return "", fmt.Errorf("secret file %s=%q is empty", fileEnv, filePath)
		}
		return secret, nil
	}
	return strings.TrimSpace(os.Getenv(envName)), nil
}
