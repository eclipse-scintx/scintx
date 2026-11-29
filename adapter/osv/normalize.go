// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package osv

import (
	"strings"

	"github.com/eclipse-scintx/scintx/adapter"
)

// This file maps OSV records into normalized SCINTX Findings while preserving
// identifiers, relationships, affected package context, and provider provenance
// (#94, #98).

// normalizeFinding converts a full OSV Vulnerability record into a normalized
// SCINTX adapter.Finding for the submitted artifact PURL.
func normalizeFinding(v Vulnerability, artifactPURL string, isMalware bool) adapter.Finding {
	findingType := adapter.FindingTypeVulnerability
	if isMalware {
		findingType = adapter.FindingTypeMalware
	}
	title := strings.TrimSpace(v.Summary)
	if title == "" {
		title = v.ID
	}
	return adapter.Finding{
		ID:          v.ID,
		Type:        findingType,
		Severity:    extractSeverity(v, artifactPURL),
		Title:       title,
		Description: v.Details,
		Artifact:    &adapter.ArtifactInput{PURL: artifactPURL},
		Identifiers: collectIdentifiers(v),
		Metadata:    buildFindingMetadata(v, artifactPURL),
	}
}

// collectIdentifiers returns a deduplicated list of advisory identifiers
// starting with the primary OSV ID followed by aliases and upstream IDs.
func collectIdentifiers(v Vulnerability) []string {
	ids := append([]string{v.ID}, v.Aliases...)
	ids = append(ids, v.Upstream...)
	return adapter.DeduplicateStrings(ids...)
}

// buildFindingMetadata preserves OSV relationships, timestamps, severity
// vectors, affected package entries, references, and database_specific fields
// using the shared adapter.MetaKey* constants (#98).
func buildFindingMetadata(v Vulnerability, artifactPURL ...string) map[string]any {
	meta := make(map[string]any)
	if v.SchemaVersion != "" {
		meta[adapter.MetaKeySchemaVersion] = v.SchemaVersion
	}
	if v.Published != "" {
		meta[adapter.MetaKeyPublished] = v.Published
	}
	if v.Modified != "" {
		meta[adapter.MetaKeyModified] = v.Modified
	}
	if v.Withdrawn != "" {
		meta[adapter.MetaKeyWithdrawn] = v.Withdrawn
	}
	if len(v.Aliases) > 0 {
		meta[adapter.MetaKeyAliases] = v.Aliases
	}
	if len(v.Related) > 0 {
		meta[adapter.MetaKeyRelated] = v.Related
	}
	if len(v.Upstream) > 0 {
		meta[adapter.MetaKeyUpstream] = v.Upstream
	}
	targetPURL := ""
	if len(artifactPURL) > 0 {
		targetPURL = artifactPURL[0]
	}
	if sev := collectSeverityEntries(v, targetPURL); len(sev) > 0 {
		meta[adapter.MetaKeySeverity] = sev
	}
	if len(v.Affected) > 0 {
		meta[adapter.MetaKeyAffected] = v.Affected
	}
	if len(v.References) > 0 {
		meta[adapter.MetaKeyReferences] = v.References
	}
	if len(v.DatabaseSpecific) > 0 {
		meta[adapter.MetaKeyDatabaseSpecific] = v.DatabaseSpecific
	}
	if len(meta) == 0 {
		return nil
	}
	return meta
}

// collectSeverityEntries combines top-level v.Severity and package-matched
// affected[].severity entries (deduplicating identical type+score pairs) so
// package-level CVSS vectors are never dropped when top-level entries also
// exist (#98).
func collectSeverityEntries(v Vulnerability, targetPURL string) []SeverityEntry {
	seen := make(map[string]struct{})
	var out []SeverityEntry
	add := func(entries []SeverityEntry) {
		for _, e := range entries {
			if e.Type == "" && e.Score == "" {
				continue
			}
			key := e.Type + "|" + e.Score
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, e)
		}
	}
	add(v.Severity)
	for _, aff := range filterMatchingAffected(v.Affected, targetPURL) {
		add(aff.Severity)
	}
	return out
}
