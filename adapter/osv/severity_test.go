// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package osv

import (
	"testing"

	"github.com/eclipse-scintx/scintx/adapter"
)

// CVSS vectors of the severity tests, named by the score they give.
const (
	v2VectorBase75     = "AV:N/AC:L/Au:N/C:P/I:P/A:P"
	v2VectorBase100    = "AV:N/AC:L/Au:N/C:C/I:C/A:C"
	v30VectorBase98    = "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	v31VectorBase75    = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
	v31VectorBase98    = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	v31VectorTemporal  = v31VectorBase98 + "/E:U/RL:O/RC:U" // Base 9.8, Temporal 7.8.
	v31VectorRepeatsAV = "CVSS:3.1/AV:N/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	v4VectorBase69     = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:L/SA:N"
	v4VectorIncomplete = "CVSS:4.0/AV:N"
)

// cvss builds the severity entries of a record from pairs of type and score.
func cvss(typeAndScore ...string) []SeverityEntry {
	var entries []SeverityEntry
	for i := 0; i+1 < len(typeAndScore); i += 2 {
		entries = append(entries, SeverityEntry{Type: typeAndScore[i], Score: typeAndScore[i+1]})
	}
	return entries
}

// TestExtractSeverity checks which rating of a record becomes its severity:
// the provider's label, a CVSS score or vector, or none (OSV-S1, OSV-S4).
func TestExtractSeverity(t *testing.T) {
	label := func(key, value string) map[string]any { return map[string]any{key: value} }
	for _, tc := range []struct {
		name string
		v    Vulnerability
		want adapter.Severity
	}{
		{"label in ecosystem_specific", Vulnerability{Affected: []AffectedEntry{{EcosystemSpecific: label(adapter.MetaKeySeverity, "MODERATE")}}}, adapter.SeverityMedium},
		{"label in database_specific of the package", Vulnerability{Affected: []AffectedEntry{{DatabaseSpecific: label(adapter.MetaKeySeverity, "LOW")}}}, adapter.SeverityLow},
		{"label in database_specific of the record", Vulnerability{DatabaseSpecific: label(adapter.MetaKeySeverity, "NONE")}, adapter.SeverityInfo},
		{"Debian urgency label", Vulnerability{Affected: []AffectedEntry{{EcosystemSpecific: label("urgency", "unimportant")}}}, adapter.SeverityInfo},
		{"numeric score 9.8", Vulnerability{Severity: cvss("CVSS_V3", "9.8")}, adapter.SeverityCritical},
		{"numeric score 7.5", Vulnerability{Severity: cvss("CVSS_V3", "7.5")}, adapter.SeverityHigh},
		{"numeric score 5.4", Vulnerability{Severity: cvss("CVSS_V3", "5.4")}, adapter.SeverityMedium},
		{"numeric score 2.1 on the package", Vulnerability{Affected: []AffectedEntry{{Severity: cvss("CVSS_V3", "2.1")}}}, adapter.SeverityLow},
		{"numeric score 0.0", Vulnerability{Severity: cvss("CVSS_V3", "0.0")}, adapter.SeverityInfo},
		{"v3.1 vector", Vulnerability{Severity: cvss("CVSS_V3", v31VectorBase98)}, adapter.SeverityCritical},
		{"v4.0 vector", Vulnerability{Severity: cvss("CVSS_V4", v4VectorBase69)}, adapter.SeverityMedium},
		{"v2.0 vector alone, written without a prefix as OSV does", Vulnerability{Severity: cvss("CVSS_V2", v2VectorBase75)}, adapter.SeverityHigh},
		{"v3 Temporal metrics lower critical to high", Vulnerability{Severity: cvss("CVSS_V3", v31VectorTemporal)}, adapter.SeverityHigh},
		{"vector that breaks the vector string rules", Vulnerability{Severity: cvss("CVSS_V3", v31VectorRepeatsAV)}, adapter.SeverityUnknown},
		{"OSV-S1 record label wins over CVSS", Vulnerability{DatabaseSpecific: label(adapter.MetaKeySeverity, "LOW"), Severity: cvss("CVSS_V3", "9.8")}, adapter.SeverityLow},
		{"OSV-S1 Ubuntu label entry wins over CVSS", Vulnerability{Severity: cvss("CVSS_V3", "9.8", "Ubuntu", "low")}, adapter.SeverityLow},
		{"OSV-S4 word that is not a rating is no label", Vulnerability{Severity: cvss("CVSS_V3", "7.5"), Affected: []AffectedEntry{{EcosystemSpecific: label("urgency", "not yet assigned")}}}, adapter.SeverityHigh},
		{"OSV-S1 v4 wins over a higher v3", Vulnerability{Severity: cvss("CVSS_V3", "9.8", "CVSS_V4", v4VectorBase69)}, adapter.SeverityMedium},
		{"OSV-S1 v3.1 wins over a higher v3.0", Vulnerability{Severity: cvss("CVSS_V3", v31VectorBase75, "CVSS_V3", v30VectorBase98)}, adapter.SeverityHigh},
		{"OSV-S1 v3 wins over a higher v2", Vulnerability{Severity: cvss("CVSS_V2", v2VectorBase100, "CVSS_V3", "5.4")}, adapter.SeverityMedium},
		{"refused v4 vector is skipped for a valid v3", Vulnerability{Severity: cvss("CVSS_V4", v4VectorIncomplete, "CVSS_V3", "9.8")}, adapter.SeverityCritical},
		{"no rating at all", Vulnerability{}, adapter.SeverityUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := extractSeverity(tc.v); got != tc.want {
				t.Errorf("extractSeverity = %q, want %q", got, tc.want)
			}
		})
	}
}
