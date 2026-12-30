// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package osv

import (
	"maps"
	"regexp"
	"strings"

	"github.com/eclipse-scintx/scintx/adapter"
	"github.com/eclipse-scintx/scintx/api"
)

// This file is the OSV PURL conformance boundary (#96).
//
// Architectural boundary:
//   - Canonical PURL parsing, validation, and qualifier semantics live in the
//     shared adapter package (adapter/ecosystems.go and adapter/purl.go).
//   - This file holds every OSV.dev /v1/query deviation except VS Code
//     (OSV-3 through OSV-7 in docs/CONFORMANCE.md), including every distro
//     rule. VS Code (OSV-1, OSV-2) is in conformance_vscode.go.
//   - evaluate.go calls adaptPURL, and query_plan.go executes the returned
//     osvQueryPlan. Neither holds a provider-specific PURL workaround.

const (
	goOSVEcosystem           = "Go"
	alpineOSVEcosystemPrefix = "Alpine:"
	// debianDistroPrefix is the "<distro name>-" prefix many tools put in front
	// of the Debian release number ("debian-11"). OSV only matches the number.
	debianDistroPrefix = "debian-"
)

// osvQueryPlan describes the queries needed to evaluate a canonical PURL
// against OSV.dev while compensating for upstream PURL non-conformance (#96).
type osvQueryPlan struct {
	// QueryPURL is the PURL string mapped to OSV's expected PURL type/namespace.
	QueryPURL string
	// SendPURLQuery reports whether OSV indexes package.purl for this PURL type.
	// When false (OSV-1 pkg:vscode-extension), the PURL is converted directly
	// into FallbackQueries ({ecosystem, name, version}) without sending a
	// redundant package.purl request first.
	SendPURLQuery bool
	// FallbackQueries lists ordered ecosystem+name+version fallback queries
	// when OSV's PURL index misses valid canonical PURLs (OSV-1 through OSV-5).
	FallbackQueries []QueryRequest
}

// standardDistroPURL maps non-standard Linux distro PURL types (#71) onto the
// canonical PURL spec type and namespace indexed by OSV.dev (#96).
type standardDistroPURL struct {
	purlType  string
	namespace string
}

var distroTypeToStandardPURL = map[adapter.Ecosystem]standardDistroPURL{
	adapter.EcosystemDebian:    {"deb", "debian"},
	adapter.EcosystemUbuntu:    {"deb", "ubuntu"},
	adapter.EcosystemAlpine:    {"apk", "alpine"},
	adapter.EcosystemRocky:     {"rpm", "rocky-linux"},
	adapter.EcosystemAlmaLinux: {"rpm", "almalinux"},
}

// adaptPURL translates a validated CanonicalPURL into an osvQueryPlan
// that bridges OSV.dev's PURL conformance gaps (#96).
func adaptPURL(cp adapter.CanonicalPURL) (osvQueryPlan, error) {
	mapped := normalizeDebianDistro(normalizeOSVDistroPURL(cp))
	if err := validateOSVConformance(mapped); err != nil {
		return osvQueryPlan{}, err
	}
	return osvQueryPlan{
		QueryPURL:       mapped.String,
		SendPURLQuery:   mapped.Ecosystem() != adapter.EcosystemVSCodeExtension,
		FallbackQueries: buildConformanceFallbacks(mapped),
	}, nil
}

// normalizeOSVDistroPURL maps distro-typed PURL aliases ("pkg:debian/...",
// "pkg:ubuntu/...", "pkg:alpine/...", "pkg:rocky/...", "pkg:almalinux/...")
// onto the standard PURL types ("deb", "apk", "rpm") indexed by OSV (#96).
func normalizeOSVDistroPURL(cp adapter.CanonicalPURL) adapter.CanonicalPURL {
	std, ok := distroTypeToStandardPURL[cp.Ecosystem()]
	if !ok {
		return cp
	}
	cloned := *cp.Parsed
	cloned.Type = std.purlType
	ns := strings.TrimPrefix(cloned.Namespace, std.namespace+"/")
	if ns == "" || ns == std.namespace {
		cloned.Namespace = std.namespace
	} else {
		cloned.Namespace = std.namespace + "/" + ns
	}
	return adapter.CanonicalPURL{Parsed: &cloned, String: cloned.String()}
}

// normalizeDebianDistro rewrites "?distro=debian-11" to "?distro=11" on a
// Debian PURL (OSV-7). Both name the same release. OSV only knows the second
// form. Any other distro value is sent unchanged.
func normalizeDebianDistro(cp adapter.CanonicalPURL) adapter.CanonicalPURL {
	if cp.Ecosystem() != adapter.EcosystemDeb || cp.Namespace() != "debian" {
		return cp
	}
	distro := strings.ToLower(cp.Qualifier(adapter.PURLQualifierDistro))
	release, ok := strings.CutPrefix(distro, debianDistroPrefix)
	if !ok || release == "" || release[0] < '0' || release[0] > '9' {
		return cp
	}
	// Copy before changing: cp.Parsed is shared with the caller.
	cloned := *cp.Parsed
	cloned.Qualifiers = maps.Clone(cp.Parsed.Qualifiers)
	cloned.Qualifiers[adapter.PURLQualifierDistro] = release
	return adapter.CanonicalPURL{Parsed: &cloned, String: cloned.String()}
}

// osvHonoursQualifier reports the qualifiers that OSV.dev takes into account
// for the type of cp, or that this adapter handles itself.
//
// OSV ignores repository_url on every type except VS Code. A PURL for a
// private registry would get the findings of the public package (OSV-6).
func osvHonoursQualifier(cp adapter.CanonicalPURL) func(key string) bool {
	eco := cp.Ecosystem()
	return func(key string) bool {
		switch eco {
		case adapter.EcosystemDeb, adapter.EcosystemAPK, adapter.EcosystemRPM:
			// distro names the release. epoch is part of the version.
			// Debian and Alpine use distro (OSV-4, OSV-7). On Ubuntu and
			// RPM distros OSV reads neither and reports for all releases.
			// That is more findings, never fewer, so it is not refused.
			// See "Known limits" in docs/CONFORMANCE.md.
			return key == adapter.PURLQualifierDistro || key == "epoch"
		case adapter.EcosystemVSCodeExtension:
			// validateVSCodeRepository checks this one (OSV-1).
			return key == adapter.PURLQualifierRepositoryURL
		}
		return false
	}
}

// validateOSVConformance fails closed on PURLs that OSV.dev cannot answer
// correctly: it would report "no findings" for a package it did not really
// look up, or findings of a different package (#96):
//   - OSV-1/OSV-2: VS Code extensions from registries other than Visual Studio
//     Marketplace or Open VSX.
//   - OSV-4: Alpine APK PURLs whose "?distro=" is missing or names no release.
//   - OSV-6: qualifiers OSV ignores, such as a non-default repository_url.
func validateOSVConformance(cp adapter.CanonicalPURL) error {
	if err := validateVSCodeRepository(cp); err != nil {
		return err
	}
	if err := adapter.CheckQualifiers(AdapterSlug, cp, osvHonoursQualifier(cp)); err != nil {
		return err
	}
	if cp.Ecosystem() == adapter.EcosystemAPK && cp.Namespace() == "alpine" && alpineRelease(cp) == "" {
		return &adapter.AdapterError{
			Code:    adapter.ErrUnsupportedInput,
			Message: "osv adapter requires a distro qualifier with a release number on Alpine PURLs, for example ?distro=v3.14",
		}
	}
	return nil
}

// alpineDistroRe matches the distro values that name an Alpine release: "3.14",
// "v3.14", "alpine-3.14", each also with a patch number such as "3.14.2".
var alpineDistroRe = regexp.MustCompile(`^(?:alpine-)?v?([0-9]+\.[0-9]+)(?:\.[0-9]+)*$`)

// alpineRelease returns the release of an Alpine PURL as OSV names it, such as
// "v3.14", or "" when distro names none. OSV keeps one ecosystem per release
// branch. It has none for "v3.14.2" or "edge", and would answer "no findings".
func alpineRelease(cp adapter.CanonicalPURL) string {
	m := alpineDistroRe.FindStringSubmatch(strings.ToLower(cp.Qualifier(adapter.PURLQualifierDistro)))
	if m == nil {
		return ""
	}
	return "v" + m[1]
}

// buildConformanceFallbacks returns ecosystem+name+version fallback queries
// using decoded canonical PURL components (automatically handling OSV-5
// percent-decoded '+' in package names such as "libstdc++") (#96).
func buildConformanceFallbacks(cp adapter.CanonicalPURL) []QueryRequest {
	switch cp.Ecosystem() {
	case adapter.EcosystemVSCodeExtension:
		return buildVSCodeFallbacks(cp)
	case adapter.EcosystemGolang:
		// OSV-3: OSV's /v1/query PURL handler lowercases pkg:golang paths and
		// misses mixed-case Go modules unless queried via ecosystem="Go".
		modPath := cp.FullName()
		if modPath == strings.ToLower(modPath) {
			return nil
		}
		ver := cp.Version()
		if len(ver) > 1 && (ver[0] == 'v' || ver[0] == 'V') && ver[1] >= '0' && ver[1] <= '9' {
			ver = ver[1:]
		}
		return []QueryRequest{{Package: &PackageQuery{Ecosystem: goOSVEcosystem, Name: modPath}, Version: ver}}
	case adapter.EcosystemAPK:
		// OSV-4: OSV stores Alpine advisories under ecosystem="Alpine:vX.Y"
		// and omits ?distro= from package.purl.
		if cp.Namespace() != "alpine" {
			return nil
		}
		release := alpineRelease(cp)
		if release == "" {
			return nil
		}
		return []QueryRequest{{
			Package: &PackageQuery{Ecosystem: alpineOSVEcosystemPrefix + release, Name: cp.Name()},
			Version: cp.Version(),
		}}
	default:
		return nil
	}
}

// mapOSVQueryPURL returns the PURL string OSV indexes for canonicalPURL
// (see normalizeOSVDistroPURL). An unparsable input is returned unchanged.
func mapOSVQueryPURL(canonicalPURL string) string {
	p, err := api.ParsePurl(canonicalPURL)
	if err != nil {
		return canonicalPURL
	}
	return normalizeOSVDistroPURL(adapter.CanonicalPURL{Parsed: p, String: p.String()}).String
}
