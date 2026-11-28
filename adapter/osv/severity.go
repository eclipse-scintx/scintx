// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package osv

import (
	"strings"

	"github.com/eclipse-scintx/scintx/adapter"
)

// This file extracts normalized SCINTX adapter.Severity values from OSV
// advisory records using the shared adapter severity helpers (#94, #98).

// metaKeyUrgency is used by Debian, Ubuntu, and Alpine OSV advisories under
// affected[].ecosystem_specific to record qualitative urgency ratings.
const metaKeyUrgency = "urgency"

// extractSeverity maps an OSV record's severity fields to SCINTX Severity for
// the queried artifactPURL.
//
// Precedence rules (#94, #98):
//  1. MAL-* malicious-package advisories are always Critical.
//  2. Only affected[] entries that match artifactPURL (or have no package set)
//     are inspected first, so a multi-package advisory never picks a severity
//     that belongs to a different package. If no affected[] entry matches, all
//     affected[] entries are considered as a fallback.
//  3. Within each tier (database/ecosystem labels, then CVSS scores/vectors),
//     all entries are evaluated and the highest severity is selected so a lower
//     score listed first cannot shadow a higher one.
func extractSeverity(v Vulnerability, artifactPURL ...string) adapter.Severity {
	if strings.HasPrefix(v.ID, malwareIDPrefix) {
		return adapter.SeverityCritical
	}

	targetPURL := ""
	if len(artifactPURL) > 0 {
		targetPURL = artifactPURL[0]
	}
	matchedAffected := filterMatchingAffected(v.Affected, targetPURL)

	var bestLabel adapter.Severity
	if sev, ok := severityFromMap(v.DatabaseSpecific); ok {
		bestLabel = maxSeverity(bestLabel, sev)
	}
	for _, aff := range matchedAffected {
		if sev, ok := severityFromMap(aff.EcosystemSpecific); ok {
			bestLabel = maxSeverity(bestLabel, sev)
		}
		if sev, ok := severityFromMap(aff.DatabaseSpecific); ok {
			bestLabel = maxSeverity(bestLabel, sev)
		}
	}

	var bestCVSS adapter.Severity
	for _, s := range v.Severity {
		if sev, ok := adapter.SeverityFromCVSSScore(s.Score); ok {
			bestCVSS = maxSeverity(bestCVSS, sev)
		}
	}
	for _, aff := range matchedAffected {
		for _, s := range aff.Severity {
			if sev, ok := adapter.SeverityFromCVSSScore(s.Score); ok {
				bestCVSS = maxSeverity(bestCVSS, sev)
			}
		}
	}

	// Prefer the highest severity across CVSS vectors and qualitative labels.
	if best := maxSeverity(bestCVSS, bestLabel); best != "" {
		return best
	}
	return adapter.SeverityUnknown
}

// filterMatchingAffected returns the subset of affected entries whose package
// matches targetPURL. If targetPURL is empty or no entry matches (for example,
// when upstream uses a non-standard package name), all entries are returned.
func filterMatchingAffected(affected []AffectedEntry, targetPURL string) []AffectedEntry {
	if targetPURL == "" || len(affected) <= 1 {
		return affected
	}
	targetCoord := stripPURLVersionAndTail(mapOSVQueryPURL(targetPURL))
	targetName := extractPURLPackageName(targetCoord)

	var matched []AffectedEntry
	for _, aff := range affected {
		if aff.Package == nil {
			matched = append(matched, aff)
			continue
		}
		if aff.Package.PURL != "" && strings.EqualFold(stripPURLVersionAndTail(aff.Package.PURL), targetCoord) {
			matched = append(matched, aff)
			continue
		}
		if aff.Package.Name != "" && targetName != "" &&
			(strings.EqualFold(aff.Package.Name, targetName) ||
				strings.EqualFold(strings.ReplaceAll(aff.Package.Name, ".", "/"), targetName)) {
			matched = append(matched, aff)
		}
	}
	if len(matched) > 0 {
		return matched
	}
	return affected
}

func stripPURLVersionAndTail(purl string) string {
	coord, _ := splitPURLCoordAndQuery(purl)
	if at := strings.LastIndexByte(coord, '@'); at > 0 {
		return coord[:at]
	}
	return coord
}

func extractPURLPackageName(coordWithoutVer string) string {
	// Drop "pkg:<type>/" prefix to leave "<namespace>/<name>" or "<name>".
	rest := strings.TrimPrefix(coordWithoutVer, "pkg:")
	if slash := strings.IndexByte(rest, '/'); slash >= 0 {
		return rest[slash+1:]
	}
	return ""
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
