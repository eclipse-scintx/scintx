// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package ossindex

import (
	"regexp"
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
//     specification (OSSI-1 through OSSI-4 in docs/CONFORMANCE.md):
//       1. OSS Index fails to match coordinates containing ?qualifiers or
//          #subpath (OSSI-1). Artifact-selection qualifiers and default
//          repository_url values are stripped; package-identifying qualifiers
//          ("epoch", "distro", "channel", or non-default registries) fail
//          closed with unsupported_artifact_input.
//       2. OSS Index matches Composer versions only in the exact form
//          Packagist lists them, with or without a leading 'v' (OSSI-2).
//       3. OSS Index indexes Go module versions by their Git tag without the
//          Go module resolver's '+incompatible' suffix, so a Go coordinate
//          carrying '+incompatible' ('%2Bincompatible') matches nothing unless
//          the suffix is stripped (OSSI-3).
//       4. OSS Index does not fold "." in PyPI names as the specification
//          does, so the canonical name "ruamel-yaml" does not match
//          "ruamel.yaml". The name is sent with the dots the client
//          submitted (OSSI-4).

// goIncompatibleSuffix is the canonical percent-encoded form of Go's
// "+incompatible" module version suffix (#96).
const goIncompatibleSuffix = "%2Bincompatible"

// adaptPURL validates that cp's qualifiers can be safely represented on OSS
// Index and returns the minimized coordinate string expected by
// POST /api/v3/component-report (#96).
func adaptPURL(cp adapter.CanonicalPURL) (string, error) {
	if err := checkOSSIndexQualifiers(cp); err != nil {
		return "", err
	}
	return formatOSSIndexCoordinate(cp), nil
}

// checkOSSIndexQualifiers inspects the decoded qualifiers of cp using the
// shared canonical qualifier and registry helpers in package adapter (#96).
//
// The loop that was here moved to adapter.CheckQualifiers, because the OSV
// adapter needs the same rule. OSS Index honours no qualifier at all, so no
// "honoured" function is passed.
func checkOSSIndexQualifiers(cp adapter.CanonicalPURL) error {
	return adapter.CheckQualifiers(AdapterSlug, cp, nil)
}

// ErrUnsupportedInputCode aliases adapter.ErrUnsupportedInput for concise error construction.
const ErrUnsupportedInputCode = adapter.ErrUnsupportedInput

// formatOSSIndexCoordinate strips qualifiers and subpath via cp.BaseCoordinate()
// (OSSI-1), keeps leading 'v' prefixes intact (OSSI-2), and strips Go's
// '+incompatible' ('%2Bincompatible') version suffix so Go module coordinates
// match OSS Index's Git-tag-indexed records (OSSI-3). Canonical '%2B' in other
// ecosystems (such as Cargo '+<lib-version>' build tags) is preserved as-is
// because OSS Index matches and echoes '%2B' natively (#96).
//
// For PyPI the name is sent with its dots (OSSI-4, see pypiRegistryName).
func formatOSSIndexCoordinate(cp adapter.CanonicalPURL) string {
	base := cp.BaseCoordinate()
	if cp.Ecosystem() == adapter.EcosystemPyPI {
		return "pkg:pypi/" + pypiRegistryName(cp) + "@" + cp.Parsed.Version
	}
	if cp.Ecosystem() == adapter.EcosystemGolang {
		if at := strings.LastIndexByte(base, '@'); at >= 0 {
			ver := base[at+1:]
			if len(ver) > len(goIncompatibleSuffix) &&
				strings.EqualFold(ver[len(ver)-len(goIncompatibleSuffix):], goIncompatibleSuffix) {
				return base[:len(base)-len(goIncompatibleSuffix)]
			}
		}
	}
	return base
}

// pypiPlainNameRe matches a PyPI name that needs no percent-encoding.
var pypiPlainNameRe = regexp.MustCompile(`^[a-z0-9._-]+$`)

// pypiDashRunRe matches a run of "-" and "_". OSS Index folds each run into
// one "-". It leaves "." alone.
var pypiDashRunRe = regexp.MustCompile(`[-_]+`)

// pypiRegistryName returns the PyPI name to send to OSS Index (OSSI-4).
//
// The PURL specification folds every run of "-", "_", and "." in a PyPI name
// into one "-". So the canonical name of "ruamel.yaml" is "ruamel-yaml".
// OSS Index folds case and "_" itself, but it does not fold ".". Checked live
// on 2026-11-28: "ruamel.yaml@0.16.0" returns one advisory, "ruamel-yaml"
// and "ruamel_yaml" return none.
//
// The dots cannot be recovered from the canonical name. So the name is taken
// from the spelling the client submitted. It is lowercased, and runs of "-"
// and "_" become one "-", exactly as OSS Index does. Only the dots stay.
// If that spelling holds a character that would need percent-encoding, the
// canonical name is used instead.
//
// The folding is done here and not left to OSS Index, because the adapter
// checks that the coordinate in the answer is the one it asked for. A live
// run showed "jupyter_server" coming back as "jupyter-server", which that
// check refused.
func pypiRegistryName(cp adapter.CanonicalPURL) string {
	_, submitted := cp.SubmittedFullName()
	if name := strings.ToLower(submitted); pypiPlainNameRe.MatchString(name) {
		return pypiDashRunRe.ReplaceAllString(name, "-")
	}
	return cp.Parsed.Name
}
