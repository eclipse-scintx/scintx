// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package ossindex

import (
	"strings"

	"github.com/eclipse-scintx/scintx/adapter"
)

// This file maps OSS Index ComponentReport and Vulnerability entries into
// normalized SCINTX Findings while preserving CVE/Sonatype identifiers, CVSS
// scores and vectors, CWEs, affected version ranges, and component provenance (#98).

// normalizeFinding converts one OSS Index Vulnerability and its enclosing
// ComponentReport into a normalized SCINTX adapter.Finding.
func normalizeFinding(comp ComponentReport, v Vulnerability, artifactPURL string) adapter.Finding {
	title := strings.TrimSpace(v.Title)
	if title == "" {
		title = strings.TrimSpace(v.DisplayName)
	}
	if title == "" {
		title = v.ID
	}

	return adapter.Finding{
		ID:          v.ID,
		Type:        adapter.FindingTypeVulnerability,
		Severity:    extractSeverity(v),
		Title:       title,
		Description: v.Description,
		Artifact: &adapter.ArtifactInput{
			PURL: artifactPURL,
		},
		Identifiers: collectOSSIndexIdentifiers(v),
		Metadata:    buildFindingMetadata(comp, v),
	}
}

// collectOSSIndexIdentifiers returns deduplicated advisory identifiers for v.
// DisplayName is included only when it is a token-like identifier (no spaces)
// rather than a prose description (#98).
func collectOSSIndexIdentifiers(v Vulnerability) []string {
	dn := strings.TrimSpace(v.DisplayName)
	if strings.ContainsAny(dn, " \t\r\n") {
		dn = ""
	}
	return adapter.DeduplicateStrings(v.ID, v.CVE, dn)
}

// extractSeverity maps an OSS Index vulnerability's numeric cvssScore (or
// cvssVector when cvssScore is omitted) onto the standardized SCINTX Severity
// scale using the shared adapter helpers (#72, #98).
//
// The score comes first for two reasons (see docs/CONFORMANCE.md):
//   - OSSI-S1: the score and the vector of one entry can disagree. The score
//     is the rating OSS Index itself shows.
//   - OSSI-S2: some vectors are not valid vector strings, such as a CVSS v3
//     vector without its "CVSS:3.x/" prefix. The shared reader refuses them,
//     so such a vector gives no severity.
func extractSeverity(v Vulnerability) adapter.Severity {
	if v.CVSSScore != nil {
		if sev, ok := adapter.SeverityFromCVSSFloat(*v.CVSSScore); ok {
			return sev
		}
	}
	if v.CVSSVector != "" {
		if sev, ok := adapter.SeverityFromCVSSScore(v.CVSSVector); ok {
			return sev
		}
	}
	return adapter.SeverityUnknown
}

// buildFindingMetadata preserves OSS Index vulnerability attributes (CVE, CWE,
// CVSS score/vector, affected versionRanges, advisory references) and component
// provenance using the shared adapter.MetaKey* constants (#98).
func buildFindingMetadata(comp ComponentReport, v Vulnerability) map[string]any {
	meta := make(map[string]any)
	if v.DisplayName != "" {
		meta[adapter.MetaKeyDisplayName] = v.DisplayName
	}
	if v.CVE != "" {
		meta[adapter.MetaKeyCVE] = v.CVE
	}
	if v.CWE != "" {
		meta[adapter.MetaKeyCWE] = v.CWE
	}
	if v.CVSSScore != nil {
		meta[adapter.MetaKeyCVSSScore] = *v.CVSSScore
	}
	if v.CVSSVector != "" {
		meta[adapter.MetaKeyCVSSVector] = v.CVSSVector
	}
	if len(v.VersionRanges) > 0 {
		meta[adapter.MetaKeyVersionRanges] = v.VersionRanges
	}
	if refs := adapter.DeduplicateStrings(append([]string{v.Reference}, v.ExternalReferences...)...); len(refs) > 0 {
		meta[adapter.MetaKeyReferences] = refs
	}
	if comp.Coordinates != "" {
		meta[adapter.MetaKeyComponentCoordinates] = comp.Coordinates
	}
	if comp.Reference != "" {
		meta[adapter.MetaKeyComponentReference] = comp.Reference
	}
	if comp.Description != "" {
		meta[adapter.MetaKeyComponentDescription] = comp.Description
	}
	if len(meta) == 0 {
		return nil
	}
	return meta
}
