// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package osv

import (
	"strings"

	"github.com/eclipse-scintx/scintx/adapter"
	"github.com/eclipse-scintx/scintx/api"
)

// This file extracts normalized SCINTX adapter.Severity values from OSV
// advisory records using the shared canonical adapter severity and package
// coordinate matching helpers (#94, #98).

// metaKeyUrgency is used by Debian, Ubuntu, and Alpine OSV advisories under
// affected[].ecosystem_specific to record qualitative urgency ratings.
const metaKeyUrgency = "urgency"

// extractSeverity maps an OSV record's severity fields to SCINTX Severity for
// the queried artifactPURL.
//
// One record can carry several ratings that disagree. A GitHub advisory can
// have a CVSS v3 and a CVSS v4 vector with different scores. A distribution
// record can have a CVSS vector that rates the bug in general, next to the
// distribution's own label that rates the bug as that distribution ships it.
// The rules below pick one rating. Every rating stays in the finding's
// metadata (see collectSeverityEntries).
//
// Precedence rules (#94, #98). The IDs are those of docs/CONFORMANCE.md:
// rule 1 is OSV-S2, rule 2 is OSV-S3, rules 3 and 4 are OSV-S1, and the
// label words are OSV-S4.
//  1. MAL-* malicious-package advisories are always Critical.
//  2. Only affected[] entries that match artifactPURL (via the shared
//     canonical adapter.MatchesPackageCoordinate helper) are inspected,
//     so a multi-package advisory never picks a severity belonging to a
//     different package.
//  3. The provider's own label wins when the record has one. The provider
//     knows how it builds and ships the package. Trivy and Grype follow the
//     same rule.
//  4. Without a label, the vector of the newest CVSS version wins
//     (see newestCVSSSeverity).
//  5. A record with neither is Unknown.
func extractSeverity(v Vulnerability, artifactPURL ...string) adapter.Severity {
	if strings.HasPrefix(v.ID, malwareIDPrefix) {
		return adapter.SeverityCritical
	}

	targetPURL := ""
	if len(artifactPURL) > 0 {
		targetPURL = artifactPURL[0]
	}
	matchedAffected := filterMatchingAffected(v.Affected, targetPURL)

	// The severity entries of the record: top-level and package-level.
	entries := append([]SeverityEntry{}, v.Severity...)
	for _, aff := range matchedAffected {
		entries = append(entries, aff.Severity...)
	}

	if label := providerLabel(v, matchedAffected, entries); label != "" {
		return label
	}
	if cvss := newestCVSSSeverity(entries); cvss != "" {
		return cvss
	}
	return adapter.SeverityUnknown
}

// providerLabel returns the provider's own qualitative rating of the record,
// or "" when it has none. The label is read from three places:
//   - database_specific.severity of the record (GitHub, Bitnami),
//   - ecosystem_specific or database_specific of a matching affected entry
//     (Debian "urgency", Android "severity"),
//   - a severity entry that is a word and not a CVSS vector (type "Ubuntu").
//
// When several labels apply, the highest wins. A Debian record lists one
// urgency per release, and the PURL does not always name the release.
//
// Words that are not a rating, such as Debian's "not yet assigned" and
// "end-of-life", are skipped.
func providerLabel(v Vulnerability, matchedAffected []AffectedEntry, entries []SeverityEntry) adapter.Severity {
	var best adapter.Severity
	if sev, ok := severityFromMap(v.DatabaseSpecific); ok {
		best = maxSeverity(best, sev)
	}
	for _, aff := range matchedAffected {
		if sev, ok := severityFromMap(aff.EcosystemSpecific); ok {
			best = maxSeverity(best, sev)
		}
		if sev, ok := severityFromMap(aff.DatabaseSpecific); ok {
			best = maxSeverity(best, sev)
		}
	}
	for _, entry := range entries {
		if cvssVersion(entry) != 0 {
			continue
		}
		if sev, ok := adapter.ParseSeverityLabel(entry.Score); ok {
			best = maxSeverity(best, sev)
		}
	}
	return best
}

// newestCVSSSeverity returns the rating of the newest CVSS version among
// entries, or "" when no entry gives one. The order is v4.0, v3.1, v3.0,
// v2.0. A newer version is the newer assessment of the same bug. When two
// entries have the same version, the higher rating wins.
//
// An entry whose vector is refused by the strict reader is skipped, so an
// older valid vector can still rate the record.
func newestCVSSSeverity(entries []SeverityEntry) adapter.Severity {
	var best adapter.Severity
	bestVersion := 0
	for _, entry := range entries {
		version := cvssVersion(entry)
		if version == 0 || version < bestVersion {
			continue
		}
		sev, ok := adapter.SeverityFromCVSSScore(entry.Score)
		if !ok {
			continue
		}
		if version > bestVersion {
			best, bestVersion = sev, version
		} else {
			best = maxSeverity(best, sev)
		}
	}
	return best
}

// cvssVersion returns the CVSS version of a severity entry as a number that
// sorts by age: 40, 31, 30, or 20. It returns 0 for an entry that is not
// CVSS, such as the "Ubuntu" type. The entry's type names the major version.
// Only the vector prefix tells v3.0 from v3.1.
func cvssVersion(entry SeverityEntry) int {
	switch entry.Type {
	case "CVSS_V4":
		return 40
	case "CVSS_V3":
		if strings.HasPrefix(strings.TrimSpace(entry.Score), "CVSS:3.0/") {
			return 30
		}
		return 31
	case "CVSS_V2":
		return 20
	default:
		return 0
	}
}

// filterMatchingAffected returns the subset of affected entries whose package
// matches targetPURL using the shared canonical adapter.MatchesPackageCoordinate
// helper. If targetPURL is empty or no entry matches, all entries are returned.
func filterMatchingAffected(affected []AffectedEntry, targetPURL string) []AffectedEntry {
	if targetPURL == "" || len(affected) <= 1 {
		return affected
	}
	parsed, err := api.ParsePurl(mapOSVQueryPURL(targetPURL))
	if err != nil {
		return affected
	}
	target := adapter.CanonicalPURL{Parsed: parsed, String: parsed.String()}

	var matched []AffectedEntry
	for _, aff := range affected {
		if aff.Package == nil || adapter.MatchesPackageCoordinate(target, aff.Package.PURL, aff.Package.Name) {
			matched = append(matched, aff)
		}
	}
	if len(matched) > 0 {
		return matched
	}
	return affected
}

func maxSeverity(a, b adapter.Severity) adapter.Severity {
	if adapter.SeverityRank(b) > adapter.SeverityRank(a) {
		return b
	}
	return a
}

func severityFromMap(m map[string]any) (adapter.Severity, bool) {
	if len(m) == 0 {
		return "", false
	}
	for _, key := range []string{adapter.MetaKeySeverity, metaKeyUrgency} {
		if raw, ok := m[key].(string); ok {
			if sev, parsed := adapter.ParseSeverityLabel(raw); parsed {
				return sev, true
			}
		}
	}
	return "", false
}
