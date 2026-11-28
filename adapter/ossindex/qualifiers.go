// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package ossindex

import (
	"fmt"
	"strings"

	"github.com/eclipse-scintx/scintx/adapter"
)

// This file is the Sonatype OSS Index PURL conformance boundary (#96).
//
// Architectural boundary:
//   - Canonical PURL parsing, qualifier classification
//     (adapter.IsArtifactSelectionQualifier), and default registry host rules
//     (adapter.IsDefaultRegistryURL) live in the shared adapter package
//     (adapter/ecosystems.go and adapter/purl.go).
//   - This file isolates every place where Sonatype OSS Index's
//     /api/v3/component-report endpoint deviates from the canonical PURL
//     specification (OSSI-1 through OSSI-3 in docs/PURL_CONFORMANCE.md):
//       1. OSS Index fails to match coordinates containing ?qualifiers or
//          #subpath (OSSI-1). Artifact-selection qualifiers and default
//          repository_url values are stripped; package-identifying qualifiers
//          ("epoch", "distro", "channel", or non-default registries) fail
//          closed with unsupported_artifact_input.
//       2. OSS Index matches versions as listed by upstream registries (OSSI-2)
//          and expects literal '+' rather than '%2B' in version build metadata
//          (OSSI-3).

// adaptPURLForOSSIndex validates that cp's qualifiers can be safely represented
// on OSS Index and returns the minimized coordinate string expected by
// POST /api/v3/component-report (#96).
func adaptPURLForOSSIndex(cp adapter.CanonicalPURL) (string, error) {
	if err := checkOSSIndexQualifiers(cp); err != nil {
		return "", err
	}
	return formatOSSIndexCoordinate(cp), nil
}

// checkOSSIndexQualifiers inspects the decoded qualifiers of cp using the
// shared canonical qualifier and registry helpers in package adapter (#96).
func checkOSSIndexQualifiers(cp adapter.CanonicalPURL) error {
	eco := cp.Ecosystem()
	for key, value := range cp.DecodedQualifiers() {
		switch {
		case adapter.IsArtifactSelectionQualifier(key):
			continue
		case key == adapter.PURLQualifierRepositoryURL && adapter.IsDefaultRegistryURL(eco, value):
			continue
		case key == adapter.PURLQualifierRepositoryURL:
			return &adapter.AdapterError{
				Code: ErrUnsupportedInputCode,
				Message: fmt.Sprintf(
					"ossindex adapter cannot evaluate %s packages from registry %q: OSS Index only covers the default registry",
					eco, value,
				),
			}
		default:
			return &adapter.AdapterError{
				Code: ErrUnsupportedInputCode,
				Message: fmt.Sprintf(
					"ossindex adapter cannot evaluate a PURL with the %q qualifier: it may identify a different package or version",
					key,
				),
			}
		}
	}
	return nil
}

// ErrUnsupportedInputCode aliases adapter.ErrUnsupportedInput for concise error construction.
const ErrUnsupportedInputCode = adapter.ErrUnsupportedInput

// formatOSSIndexCoordinate strips qualifiers and subpath via cp.BaseCoordinate()
// (OSSI-1) and restores percent-encoded '%2B' to literal '+' in the version
// segment (OSSI-3) while keeping leading 'v' prefixes intact (OSSI-2) (#96).
func formatOSSIndexCoordinate(cp adapter.CanonicalPURL) string {
	base := cp.BaseCoordinate()
	if at := strings.LastIndexByte(base, '@'); at >= 0 {
		return base[:at+1] + strings.ReplaceAll(base[at+1:], "%2B", "+")
	}
	return base
}
