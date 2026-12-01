// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package adapter

import (
	"net/url"
	"strings"

	"github.com/eclipse-scintx/scintx/api"
)

// This file provides the shared canonical Package URL (PURL) reference model,
// qualifier semantics, default registry host table, and package-coordinate
// matching helpers used across all provider adapters (#96).
//
// Architectural boundary:
//   - Canonical PURL parsing, qualifier classification, and coordinate matching
//     live here in package adapter.
//   - Provider-specific workarounds where an upstream API deviates from the
//     canonical PURL specification live in each adapter's conformance.go file.

// Standard PURL qualifier keys defined by the Package URL specification.
const (
	PURLQualifierRepositoryURL = "repository_url"
	PURLQualifierDistro        = "distro"
)

// artifactSelectionQualifiers lists canonical PURL qualifiers that select one
// distribution file, architecture build, or download location of the same
// package release rather than naming a different package or version (#96).
var artifactSelectionQualifiers = map[string]bool{
	"type": true, "classifier": true, "arch": true, "os": true,
	"platform": true, "file_name": true, "download_url": true,
	"vcs_url": true, "checksum": true, "build": true, "subdir": true,
	"rrev": true, "prev": true,
}

// defaultEcosystemRegistryHosts lists the canonical default public registry
// host(s) per PURL ecosystem as defined in package-url/purl-spec
// (types/*-definition.json) (#96).
var defaultEcosystemRegistryHosts = map[Ecosystem][]string{
	EcosystemCargo:           {"crates.io"},
	EcosystemCocoapods:       {"cdn.cocoapods.org"},
	EcosystemComposer:        {"packagist.org", "repo.packagist.org"},
	EcosystemConan:           {"center.conan.io", "center2.conan.io"},
	EcosystemCRAN:            {"cran.r-project.org"},
	EcosystemGem:             {"rubygems.org"},
	EcosystemGolang:          {"proxy.golang.org"},
	EcosystemMaven:           {"repo.maven.apache.org", "repo1.maven.org"},
	EcosystemNPM:             {"registry.npmjs.org"},
	EcosystemNuGet:           {"api.nuget.org", "www.nuget.org"},
	EcosystemPyPI:            {"pypi.org"},
	EcosystemVSCodeExtension: {"marketplace.visualstudio.com"},
}

// CanonicalPURL wraps a validated, canonicalized Package URL and exposes its
// decoded components so provider adapters never hand-split PURL strings (#96).
type CanonicalPURL struct {
	Parsed *api.ParsedPurl
	String string
}

// Ecosystem returns the canonical PURL type as an Ecosystem.
func (c CanonicalPURL) Ecosystem() Ecosystem { return Ecosystem(c.Parsed.Type) }

// Namespace returns the percent-decoded PURL namespace (or "" if none).
func (c CanonicalPURL) Namespace() string { return c.Parsed.DecodedNamespace() }

// Name returns the percent-decoded PURL package name.
func (c CanonicalPURL) Name() string { return c.Parsed.DecodedName() }

// SubmittedNamespaceAndName returns the namespace and the name in the
// spelling of the string that was parsed, before type rules such as
// lowercasing are applied.
//
// Only a provider conformance layer may use it, and only to work around a
// provider that compares names case sensitively where the PURL type is not
// case sensitive (OSV-2). Parse SubmittedPURLOf(artifact) to get the
// client's spelling here.
func (c CanonicalPURL) SubmittedNamespaceAndName() (namespace, name string) {
	return c.Parsed.SubmittedNamespace, c.Parsed.SubmittedName
}

// SubmittedPURLOf returns the purl of a as the client wrote it. That is
// a.SubmittedPURL when the gateway kept one, and a.PURL otherwise (the client
// already wrote the canonical form). Parsing either gives the same canonical
// PURL. Only the Submitted* fields differ.
func SubmittedPURLOf(a ArtifactInput) string {
	if a.SubmittedPURL != "" {
		return a.SubmittedPURL
	}
	return a.PURL
}

// FullName returns "<namespace>/<name>" when a namespace is present, or "<name>".
func (c CanonicalPURL) FullName() string {
	ns := c.Namespace()
	if ns == "" {
		return c.Name()
	}
	return ns + "/" + c.Name()
}

// Version returns the percent-decoded PURL version.
func (c CanonicalPURL) Version() string { return c.Parsed.DecodedVersion() }

// Qualifier returns the percent-decoded value for key (or "" if absent).
func (c CanonicalPURL) Qualifier(key string) string { return c.Parsed.DecodedQualifier(key) }

// DecodedQualifiers returns all qualifiers with percent-decoded values.
func (c CanonicalPURL) DecodedQualifiers() map[string]string {
	out := make(map[string]string, len(c.Parsed.Qualifiers))
	for k := range c.Parsed.Qualifiers {
		out[k] = c.Parsed.DecodedQualifier(k)
	}
	return out
}

// BaseCoordinate returns "pkg:<type>[/<namespace>]/<name>@<version>" without
// qualifiers or subpath.
func (c CanonicalPURL) BaseCoordinate() string { return c.Parsed.BaseCoordinate() }

// PackageIdentity returns "pkg:<type>[/<namespace>]/<name>" without version,
// qualifiers, or subpath.
func (c CanonicalPURL) PackageIdentity() string {
	base := c.BaseCoordinate()
	if at := strings.LastIndexByte(base, '@'); at > 0 {
		return base[:at]
	}
	return base
}

// IsArtifactSelectionQualifier reports whether key is a canonical PURL
// qualifier that selects a file/build of a release without changing package
// identity (#96).
func IsArtifactSelectionQualifier(key string) bool {
	return artifactSelectionQualifiers[strings.ToLower(strings.TrimSpace(key))]
}

// ParseRegistryURLHost extracts the lowercase hostname from a PURL
// repository_url qualifier value. If requireScheme is true, rawURL must be an
// http or https URL; otherwise bare hostnames are also accepted (#96).
func ParseRegistryURLHost(rawURL string, requireScheme bool) (string, bool) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return "", false
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" {
		if requireScheme {
			return "", false
		}
		parsed, err = url.Parse("https://" + trimmed)
		if err != nil || parsed.Host == "" {
			return "", false
		}
	} else if requireScheme && parsed.Scheme != "https" && parsed.Scheme != "http" {
		return "", false
	}
	return strings.ToLower(parsed.Hostname()), true
}

// IsDefaultRegistryURL reports whether repoURL points to the canonical default
// public registry for eco (#96).
func IsDefaultRegistryURL(eco Ecosystem, repoURL string) bool {
	host, ok := ParseRegistryURLHost(repoURL, false)
	if !ok {
		return false
	}
	for _, covered := range defaultEcosystemRegistryHosts[eco] {
		if host == covered || (eco == EcosystemVSCodeExtension && strings.HasSuffix(host, "."+covered)) {
			return true
		}
	}
	return false
}

// MatchesPackageCoordinate reports whether an advisory package entry (given by
// candidatePURL and/or candidateName) refers to the same package as target.
func MatchesPackageCoordinate(target CanonicalPURL, candidatePURL, candidateName string) bool {
	if candidatePURL != "" {
		if parsed, err := api.ParsePurl(candidatePURL); err == nil {
			cand := CanonicalPURL{Parsed: parsed, String: parsed.String()}
			if strings.EqualFold(cand.PackageIdentity(), target.PackageIdentity()) {
				return true
			}
		}
	}
	tName := target.FullName()
	if candidateName != "" && tName != "" {
		if strings.EqualFold(candidateName, tName) ||
			strings.EqualFold(strings.ReplaceAll(candidateName, ".", "/"), tName) {
			return true
		}
	}
	return false
}
