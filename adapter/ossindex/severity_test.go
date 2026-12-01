// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package ossindex

import (
	"testing"

	"github.com/eclipse-scintx/scintx/adapter"
)

// TestSeverityConformance checks how an OSS Index entry is rated. The IDs
// are those of docs/CONFORMANCE.md. The entries are copies of live answers
// (2026-11-28).
func TestSeverityConformance(t *testing.T) {
	score := func(f float64) *float64 { return &f }
	cases := []struct {
		name string
		v    Vulnerability
		want adapter.Severity
	}{
		{
			// The vector has no impact at all, which scores 0.0. The score
			// says 2.3. The score rates the entry.
			name: "OSSI-S1 score and vector disagree (CVE-2026-7666)",
			v:    Vulnerability{CVSSScore: score(2.3), CVSSVector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"},
			want: adapter.SeverityLow,
		},
		{
			// The vector rates medium. The score says 7.2 (high).
			name: "OSSI-S1 score and vector disagree (CVE-2026-45067)",
			v:    Vulnerability{CVSSScore: score(7.2), CVSSVector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:L/SI:L/SA:N"},
			want: adapter.SeverityHigh,
		},
		{
			// A CVSS v3 vector without its prefix is not a valid vector
			// string. The score still rates the entry.
			name: "OSSI-S2 v3 vector without a prefix, with a score (CVE-2026-70609)",
			v:    Vulnerability{CVSSScore: score(5.7), CVSSVector: "AV:N/AC:H/PR:H/UI:R/S:U/C:H/I:H/A:N"},
			want: adapter.SeverityMedium,
		},
		{
			// Without a score there is nothing valid to rate by. SCINTX
			// does not guess the CVSS version.
			name: "OSSI-S2 v3 vector without a prefix, no score",
			v:    Vulnerability{CVSSVector: "AV:N/AC:H/PR:H/UI:R/S:U/C:H/I:H/A:N"},
			want: adapter.SeverityUnknown,
		},
		{
			// A CVSS v2.0 vector has no prefix by its specification. It is
			// valid and rates the entry when there is no score.
			name: "v2.0 vector, no score (CVE-2015-1831)",
			v:    Vulnerability{CVSSVector: "AV:N/AC:L/Au:N/C:P/I:P/A:P"},
			want: adapter.SeverityHigh,
		},
	}
	for _, tc := range cases {
		if got := extractSeverity(tc.v); got != tc.want {
			t.Errorf("%s: extractSeverity = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// TestSeverityFromScore checks the rating of each band of the CVSS scale.
func TestSeverityFromScore(t *testing.T) {
	score := func(f float64) *float64 { return &f }
	for _, tc := range []struct {
		vuln Vulnerability
		want adapter.Severity
	}{
		{Vulnerability{ID: "V-CRIT", CVSSScore: score(9.8)}, adapter.SeverityCritical},
		{Vulnerability{ID: "V-HIGH", CVSSScore: score(7.5)}, adapter.SeverityHigh},
		{Vulnerability{ID: "V-MED", CVSSScore: score(5.3)}, adapter.SeverityMedium},
		{Vulnerability{ID: "V-LOW", CVSSScore: score(2.1)}, adapter.SeverityLow},
		{Vulnerability{ID: "V-INFO", CVSSScore: score(0.0)}, adapter.SeverityInfo},
		{Vulnerability{ID: "V-UNK"}, adapter.SeverityUnknown},
	} {
		if got := extractSeverity(tc.vuln); got != tc.want {
			t.Errorf("%s: extractSeverity = %q, want %q", tc.vuln.ID, got, tc.want)
		}
	}
}
