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
// Precedence rules (#94, #98):
//  1. MAL-* malicious-package advisories are always Critical.
//  2. Only affected[] entries that match artifactPURL (via the shared
//     canonical adapter.MatchesPackageCoordinate helper) are inspected first,
//     so a multi-package advisory never picks a severity belonging to a
//     different package.
//  3. Across applicable CVSS vectors/scores and qualitative labels, the
//     highest severity rating is selected.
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

	if best := maxSeverity(bestCVSS, bestLabel); best != "" {
		return best
	}
	return adapter.SeverityUnknown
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
