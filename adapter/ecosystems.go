// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package adapter

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/eclipse-scintx/scintx/api"
)

// This file defines the shared canonical PURL ecosystem, digest algorithm, and
// namespace rules from the Package URL specification (#70, #71, #96).
// Provider-specific deviations from the canonical PURL specification do not
// belong here; they live in each adapter's conformance.go file.

// Ecosystem identifies a standardized Package URL (PURL) ecosystem type.
type Ecosystem string

const (
	EcosystemNPM             Ecosystem = "npm"
	EcosystemPyPI            Ecosystem = "pypi"
	EcosystemMaven           Ecosystem = "maven"
	EcosystemGolang          Ecosystem = "golang"
	EcosystemCargo           Ecosystem = "cargo"
	EcosystemGem             Ecosystem = "gem"
	EcosystemNuGet           Ecosystem = "nuget"
	EcosystemComposer        Ecosystem = "composer"
	EcosystemHex             Ecosystem = "hex"
	EcosystemPub             Ecosystem = "pub"
	EcosystemSwift           Ecosystem = "swift"
	EcosystemCRAN            Ecosystem = "cran"
	EcosystemBioconductor    Ecosystem = "bioconductor"
	EcosystemHackage         Ecosystem = "hackage"
	EcosystemConan           Ecosystem = "conan"
	EcosystemCocoapods       Ecosystem = "cocoapods"
	EcosystemConda           Ecosystem = "conda"
	EcosystemDeb             Ecosystem = "deb"
	EcosystemAPK             Ecosystem = "apk"
	EcosystemRPM             Ecosystem = "rpm"
	EcosystemDebian          Ecosystem = "debian"
	EcosystemAlpine          Ecosystem = "alpine"
	EcosystemUbuntu          Ecosystem = "ubuntu"
	EcosystemRocky           Ecosystem = "rocky"
	EcosystemAlmaLinux       Ecosystem = "almalinux"
	EcosystemVSCodeExtension Ecosystem = "vscode-extension"
)

// DigestAlgorithm identifies a supported cryptographic hash algorithm (#68, #70).
type DigestAlgorithm string

const (
	DigestSHA256 DigestAlgorithm = "sha256"
	DigestSHA384 DigestAlgorithm = "sha384"
	DigestSHA512 DigestAlgorithm = "sha512"
)

// ParseVersionedPURL validates rawPURL against the canonical PURL specification
// for supportedEcosystems and returns a structured CanonicalPURL (#96).
func ParseVersionedPURL(
	providerSlug string,
	rawPURL string,
	supportedEcosystems []Ecosystem,
) (CanonicalPURL, error) {
	trimmed := strings.TrimSpace(rawPURL)
	if trimmed == "" {
		return CanonicalPURL{}, &AdapterError{
			Code:    ErrUnsupportedInput,
			Message: providerSlug + " adapter requires a package PURL",
		}
	}
	parsed, err := api.ParsePurl(trimmed)
	if err != nil {
		return CanonicalPURL{}, &AdapterError{
			Code:    ErrUnsupportedInput,
			Message: fmt.Sprintf("invalid package PURL: %v", err),
			Cause:   err,
		}
	}
	eco := Ecosystem(parsed.Type)
	if !slices.Contains(supportedEcosystems, eco) {
		return CanonicalPURL{}, &AdapterError{
			Code:    ErrUnsupportedInput,
			Message: fmt.Sprintf("%s adapter does not support PURL ecosystem %q", providerSlug, parsed.Type),
		}
	}
	if parsed.Version == "" {
		return CanonicalPURL{}, &AdapterError{
			Code:    ErrUnsupportedInput,
			Message: providerSlug + " adapter requires a versioned package PURL",
		}
	}
	// The namespace rules of the registered PURL types (required for maven,
	// prohibited for pypi, and so on) are enforced by api.ParsePurl above,
	// from the table in api/purl_types.go. That table is the one source of
	// truth. Only types that are not registered PURL types need a rule here.
	if forbidsPURLNamespace(eco) && parsed.Namespace != "" {
		return CanonicalPURL{}, &AdapterError{
			Code:    ErrUnsupportedInput,
			Message: fmt.Sprintf("%s adapter does not allow a PURL namespace for ecosystem %q", providerSlug, parsed.Type),
		}
	}
	decodedVer := parsed.DecodedVersion()
	if strings.HasPrefix(decodedVer, "~") || strings.HasPrefix(decodedVer, "^") || strings.ContainsAny(decodedVer, "<>=*,[]() ") ||
		movingVersions[strings.ToLower(decodedVer)] || wildcardVersionRe.MatchString(decodedVer) {
		return CanonicalPURL{}, &AdapterError{
			Code:    ErrUnsupportedInput,
			Message: providerSlug + " adapter requires an exact package version, not a version range or a name such as \"latest\"",
		}
	}
	return CanonicalPURL{Parsed: parsed, String: parsed.String()}, nil
}

// movingVersions are the names, in lower case, that package managers and
// repositories give to a release or branch that changes over time. A version
// without a digit can be a real release, such as Finchley.RELEASE on Maven
// Central, so only these names are refused.
var movingVersions = map[string]bool{
	"latest": true, "latest.release": true, "latest.integration": true, "release": true,
	"stable": true, "current": true, "next": true, "canary": true, "nightly": true, "edge": true,
	"snapshot": true, "head": true, "trunk": true, "master": true, "main": true,
	"dev-master": true, "dev-main": true,
}

// wildcardVersionRe matches a version with an "x" in place of a number, such as
// "1.x". Like "latest", it names a different release from one day to the next.
var wildcardVersionRe = regexp.MustCompile(`(^|\.)[xX](\.|$)`)

// ValidateVersionedPURL verifies that rawPURL is a valid, exact-version PURL in
// supportedEcosystems and returns the canonical PURL string and encoded version.
func ValidateVersionedPURL(
	providerSlug string,
	rawPURL string,
	supportedEcosystems []Ecosystem,
) (canonicalPURL, version string, err error) {
	cp, err := ParseVersionedPURL(providerSlug, rawPURL, supportedEcosystems)
	if err != nil {
		return "", "", err
	}
	return cp.String, cp.Parsed.Version, nil
}

// forbidsPURLNamespace reports whether a namespace segment is not allowed for
// eco (#96).
//
// It only covers "bioconductor". That is a SCINTX ecosystem name (#71), not a
// registered PURL type, so the specification has no rule for it. Every
// registered type (pypi, cargo, gem, nuget, cran, hackage, pub, ...) is
// checked by api.ParsePurl.
func forbidsPURLNamespace(eco Ecosystem) bool {
	return eco == EcosystemBioconductor
}
