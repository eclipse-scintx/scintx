// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package ossindex

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/eclipse-scintx/scintx/adapter"
)

// This file decides what happens to PURL qualifiers before a coordinate is
// sent to OSS Index (#96).
//
// Background: OSS Index looks a component up by type, namespace, name, and
// version only. A coordinate that still carries qualifiers does not match.
// The adapter used to remove every qualifier without looking at it. That was
// wrong, because some qualifiers say which package is meant:
//
//   - "repository_url" names the registry. "foo" on another registry can be a
//     different package than "foo" on the default one.
//   - "epoch" is part of an RPM version.
//   - "channel" and "user" pick a different Conda or Conan package.
//
// Removing those made OSS Index answer for a different package than the one
// submitted. The rules are now:
//
//  1. A qualifier that only picks a file or build of the same release is
//     removed (droppableQualifiers).
//  2. "repository_url" is removed only when it names a registry that OSS
//     Index covers for that PURL type (coveredRegistryHosts). The registry
//     may be public or private; what matters is whether OSS Index indexes it.
//  3. Anything else fails closed with unsupported_artifact_input. The adapter
//     will not guess.

// qualifierRepositoryURL is the PURL qualifier that names a package registry.
const qualifierRepositoryURL = "repository_url"

// droppableQualifiers do not change which release is meant. They select one
// file or build of it (type, classifier, arch, ...) or record where a copy
// came from (download_url, vcs_url, checksum). Advisories are filed per
// release, so these are safe to remove before the lookup.
var droppableQualifiers = map[string]bool{
	"type": true, "classifier": true, "arch": true, "os": true,
	"platform": true, "file_name": true, "download_url": true,
	"vcs_url": true, "checksum": true, "build": true, "subdir": true,
	"rrev": true, "prev": true,
}

// coveredRegistryHosts lists, per PURL type, the hosts of the default public
// registry that OSS Index indexes. A repository_url on one of these hosts
// means "the default registry" and can be removed. Hosts are lowercase.
var coveredRegistryHosts = map[string][]string{
	"cargo":     {"crates.io"},
	"cocoapods": {"cdn.cocoapods.org"},
	"composer":  {"packagist.org", "repo.packagist.org"},
	"conan":     {"center.conan.io", "center2.conan.io"},
	"cran":      {"cran.r-project.org"},
	"gem":       {"rubygems.org"},
	"golang":    {"proxy.golang.org"},
	"maven":     {"repo.maven.apache.org", "repo1.maven.org"},
	"npm":       {"registry.npmjs.org"},
	"nuget":     {"api.nuget.org", "www.nuget.org"},
	"pypi":      {"pypi.org"},
}

// checkQualifiers inspects the qualifiers of a canonical PURL. It returns nil
// when every qualifier may be removed before the OSS Index lookup. Otherwise
// it returns an unsupported_artifact_input error that names the qualifier.
func checkQualifiers(canonical string) error {
	purlType := strings.TrimPrefix(canonical, "pkg:")
	if i := strings.IndexByte(purlType, '/'); i >= 0 {
		purlType = purlType[:i]
	}
	for key, value := range parseQualifiers(canonical) {
		switch {
		case droppableQualifiers[key]:
			continue
		case key == qualifierRepositoryURL && isCoveredRegistry(purlType, value):
			continue
		case key == qualifierRepositoryURL:
			return unsupportedQualifier(fmt.Sprintf(
				"ossindex adapter cannot evaluate %s packages from registry %q: OSS Index only covers the default registry", purlType, value))
		default:
			return unsupportedQualifier(fmt.Sprintf(
				"ossindex adapter cannot evaluate a PURL with the %q qualifier: it may identify a different package or version", key))
		}
	}
	return nil
}

// parseQualifiers returns the decoded qualifiers of a canonical PURL. The
// canonical form is "...?key=value&key=value#subpath" with lowercase keys.
func parseQualifiers(canonical string) map[string]string {
	out := map[string]string{}
	_, rest, found := strings.Cut(canonical, "?")
	if !found {
		return out
	}
	rest, _, _ = strings.Cut(rest, "#")
	for _, kv := range strings.Split(rest, "&") {
		key, raw, ok := strings.Cut(kv, "=")
		if !ok || key == "" {
			continue
		}
		value, err := url.PathUnescape(raw)
		if err != nil {
			value = raw
		}
		out[key] = value
	}
	return out
}

// isCoveredRegistry reports whether repoURL points at a registry that OSS
// Index indexes for purlType. Only the host is compared, without regard to
// case, because URL hosts are not case sensitive.
func isCoveredRegistry(purlType, repoURL string) bool {
	parsed, err := url.Parse(strings.TrimSpace(repoURL))
	if err != nil || parsed.Host == "" {
		// A bare host such as "pypi.org" has no scheme. Try it as a host.
		parsed, err = url.Parse("https://" + strings.TrimSpace(repoURL))
		if err != nil {
			return false
		}
	}
	host := strings.ToLower(parsed.Hostname())
	for _, covered := range coveredRegistryHosts[purlType] {
		if host == covered {
			return true
		}
	}
	return false
}

func unsupportedQualifier(message string) error {
	return &adapter.AdapterError{Code: adapter.ErrUnsupportedInput, Message: message}
}
