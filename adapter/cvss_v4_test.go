// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package adapter

import (
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestCVSSV4OfficialVectors verifies that cvssV4Score and
// ParseSeverity match the official FIRST.org CVSS v4.0 specification
// scoring examples and equivalence-class boundaries (#94, #98).
func TestCVSSV4OfficialVectors(t *testing.T) {
	cases := []struct {
		vector    string
		wantScore float64
		wantSev   Severity
	}{
		{
			// Modified metrics replace the base ones. Without them, each of the
			// next three scores 9.3. Expected values: Red Hat's cvss library.
			vector:    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/MSI:S",
			wantScore: 10.0,
			wantSev:   SeverityCritical,
		},
		{
			vector:    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/MPR:H",
			wantScore: 8.6,
			wantSev:   SeverityHigh,
		},
		{
			vector:    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/MAV:P",
			wantScore: 7.0,
			wantSev:   SeverityHigh,
		},
		{
			// Maximum Base-only vector (MacroVector 000100).
			vector:    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
			wantScore: 10.0,
			wantSev:   SeverityCritical,
		},
		{
			// High vulnerable impact, no subsequent impact (MacroVector 000200).
			vector:    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
			wantScore: 9.3,
			wantSev:   SeverityCritical,
		},
		{
			// PR:L with full vulnerable + subsequent impact (MacroVector 100100 = 9.4 Critical).
			vector:    "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
			wantScore: 9.4,
			wantSev:   SeverityCritical,
		},
		{
			// AT:P and PR:L with high vulnerable impact (MacroVector 110200 = 7.7 High).
			vector:    "CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
			wantScore: 7.7,
			wantSev:   SeverityHigh,
		},
		{
			// Subsequent-only low integrity impact (MacroVector 002201 = 6.9).
			vector:    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:L/SA:N",
			wantScore: 6.9,
			wantSev:   SeverityMedium,
		},
		{
			// Low vulnerable and subsequent impact with PR:L/UI:P (MacroVector 102201 = 5.1 Medium).
			vector:    "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:P/VC:L/VI:L/VA:N/SC:L/SI:L/SA:N",
			wantScore: 5.1,
			wantSev:   SeverityMedium,
		},
		{
			// Physical attack with high complexity, requirements, privileges, active UI,
			// and single high confidentiality impact (MacroVector 211200 = 4.1 Medium).
			vector:    "CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
			wantScore: 4.1,
			wantSev:   SeverityMedium,
		},
		{
			// Same physical attack with Unreported exploit maturity E:U (MacroVector 211220 = 0.6 Low).
			vector:    "CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N/E:U",
			wantScore: 0.6,
			wantSev:   SeverityLow,
		},
		{
			// Local attack with AT:P, PR:L, UI:P and low vulnerable impact (MacroVector 212201 = 1.0 Low).
			vector:    "CVSS:4.0/AV:L/AC:L/AT:P/PR:L/UI:P/VC:L/VI:L/VA:L/SC:N/SI:N/SA:N",
			wantScore: 1.0,
			wantSev:   SeverityLow,
		},
		{
			// Zero impact across both vulnerable and subsequent systems (0.0 Info).
			vector:    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N",
			wantScore: 0.0,
			wantSev:   SeverityInfo,
		},
	}

	for _, tc := range cases {
		score, ok := cvssV4Score(tc.vector)
		if !ok {
			t.Fatalf("cvssV4Score(%q) returned ok=false", tc.vector)
		}
		if math.Abs(score-tc.wantScore) > 0.05 {
			t.Errorf("cvssV4Score(%q) = %.1f, want %.1f", tc.vector, score, tc.wantScore)
		}
		sev, ok := ParseSeverity(tc.vector)
		if !ok || sev != tc.wantSev {
			t.Errorf("ParseSeverity(%q) = (%q, %v), want (%q, true)", tc.vector, sev, ok, tc.wantSev)
		}
	}

	// Reject malformed or incomplete CVSS v4.0 vectors.
	for _, bad := range []string{
		"CVSS:4.0/",
		"CVSS:4.0/AV:N/AC:L/PR:N/UI:N/VC:H/VI:H/VA:H", // missing AT, SC, SI, SA
		"CVSS:4.0/AV:X/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:S/VI:H/VA:H/SC:N/SI:N/SA:N", // S is invalid for VC
	} {
		if _, ok := ParseSeverity(bad); ok {
			t.Errorf("expected invalid CVSS v4 vector %q to be rejected", bad)
		}
	}
}

// TestCVSSV4ReferenceVectors compares the score with an independent
// implementation. testdata/cvss_v4_reference.txt has random vectors for each of
// the 270 MacroVectors, with the score that Red Hat's cvss library 3.6 gives.
func TestCVSSV4ReferenceVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "cvss_v4_reference.txt"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Fields(string(raw))
	if len(lines) != 2*539 {
		t.Fatalf("read %d fields, want %d vectors with a score each", len(lines), 539)
	}
	for i := 0; i < len(lines); i += 2 {
		want, err := strconv.ParseFloat(lines[i+1], 64)
		if err != nil {
			t.Fatal(err)
		}
		if got, ok := cvssV4Score(lines[i]); !ok || math.Abs(got-want) > 0.01 {
			t.Errorf("cvssV4Score(%q) = %v, %v, want %v", lines[i], got, ok, want)
		}
	}
}
