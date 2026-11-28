// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package adapter

import (
	"fmt"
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
	if requiresPURLNamespace(eco) && parsed.Namespace == "" {
		return CanonicalPURL{}, &AdapterError{
			Code:    ErrUnsupportedInput,
			Message: fmt.Sprintf("%s adapter requires a PURL namespace for ecosystem %q", providerSlug, parsed.Type),
		}
	}
	if forbidsPURLNamespace(eco) && parsed.Namespace != "" {
		return CanonicalPURL{}, &AdapterError{
			Code:    ErrUnsupportedInput,
			Message: fmt.Sprintf("%s adapter does not allow a PURL namespace for ecosystem %q", providerSlug, parsed.Type),
		}
	}
	decodedVer := parsed.DecodedVersion()
	if strings.HasPrefix(decodedVer, "~") || strings.HasPrefix(decodedVer, "^") || strings.ContainsAny(decodedVer, "<>=*,[]() ") {
		return CanonicalPURL{}, &AdapterError{
			Code:    ErrUnsupportedInput,
			Message: providerSlug + " adapter requires an exact package version, not a version range",
		}
	}
	return CanonicalPURL{Parsed: parsed, String: parsed.String()}, nil
}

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

// requiresPURLNamespace reports whether the canonical PURL specification
// requires a namespace segment for eco (#96).
func requiresPURLNamespace(eco Ecosystem) bool {
	switch eco {
	case EcosystemMaven, EcosystemComposer, EcosystemDeb, EcosystemAPK,
		EcosystemRPM, EcosystemSwift, EcosystemVSCodeExtension:
		return true
	default:
		return false
	}
}

// forbidsPURLNamespace reports whether the canonical PURL specification
// prohibits a namespace segment for eco (#96).
func forbidsPURLNamespace(eco Ecosystem) bool {
	switch eco {
	case EcosystemPyPI, EcosystemCargo, EcosystemGem, EcosystemNuGet,
		EcosystemCRAN, EcosystemBioconductor, EcosystemHackage, EcosystemPub:
		return true
	default:
		return false
	}
}
