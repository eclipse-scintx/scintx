// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package osv

import (
	"maps"
	"strings"

	"github.com/eclipse-scintx/scintx/adapter"
)

// This file holds the OSV.dev qualifier rules (OSV-6 and OSV-7 in
// docs/CONFORMANCE.md) (#96).
//
// Live checks against api.osv.dev (2026-11-28) showed:
//   - OSV ignores repository_url on every type except its own VS Code
//     handling. A PURL for a private npm registry got the findings of the
//     public package with the same name. That is an answer for a different
//     package (OSV-6).
//   - OSV honours distro on Debian, but only as a codename ("bullseye") or a
//     bare release number ("11"). The common "debian-11" form matched
//     nothing, so a vulnerable package looked clean (OSV-7).

// debianDistroPrefix is the "<distro name>-" prefix many tools put in front
// of the Debian release number ("debian-11").
const debianDistroPrefix = "debian-"

// osvHonoursQualifier reports the qualifiers that OSV.dev takes into account
// for the type of cp, or that this adapter handles itself.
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
