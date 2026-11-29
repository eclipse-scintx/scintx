// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package adapter

import "testing"

// This file tests the CVSS v2.0 and v3.x scores and the strict vector
// reader. The CVSS v4.0 scores are tested in cvss_v4_test.go.

// TestCVSSV2Scores checks the three worked examples of the CVSS v2.0
// specification (section 3.3). Each example gives a Base, a Temporal, and an
// Environmental score.
func TestCVSSV2Scores(t *testing.T) {
	cases := []struct {
		name                          string
		vector                        string
		base, temporal, environmental float64
	}{
		{"CVE-2002-0392", "AV:N/AC:L/Au:N/C:N/I:N/A:C/E:F/RL:OF/RC:C/CDP:H/TD:H/CR:M/IR:M/AR:H", 7.8, 6.4, 9.2},
		{"CVE-2003-0818", "AV:N/AC:L/Au:N/C:C/I:C/A:C/E:F/RL:OF/RC:C/CDP:H/TD:H/CR:M/IR:M/AR:L", 10.0, 8.3, 9.0},
		{"CVE-2003-0062", "AV:L/AC:H/Au:N/C:C/I:C/A:C/E:POC/RL:OF/RC:C/CDP:H/TD:H/CR:M/IR:M/AR:M", 6.2, 4.9, 7.5},
		// No impact at all scores 0.
		{"no impact", "AV:N/AC:L/Au:N/C:N/I:N/A:N", 0, 0, 0},
		// The adjusted impact is so small that the equations go below 0.
		// The score is held at 0.
		{"below zero", "AV:L/AC:H/Au:M/C:N/I:N/A:P/E:H/RL:ND/TD:H/CR:L/IR:H/AR:L", 0.8, 0.8, 0},
	}
	for _, tc := range cases {
		base, temporal, environmental, ok := cvssV2Scores(tc.vector)
		if !ok || base != tc.base || temporal != tc.temporal || environmental != tc.environmental {
			t.Errorf("%s: cvssV2Scores(%q) = (%v, %v, %v, %v), want (%v, %v, %v, true)",
				tc.name, tc.vector, base, temporal, environmental, ok, tc.base, tc.temporal, tc.environmental)
		}
	}
}

// TestCVSSV3Scores checks Base, Temporal, and Environmental scores of CVSS
// v3.0 and v3.1 vectors.
func TestCVSSV3Scores(t *testing.T) {
	cases := []struct {
		vector                        string
		base, temporal, environmental float64
	}{
		// Base only. Temporal and Environmental then equal the Base score.
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, 9.8, 9.8},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5, 7.5, 7.5},
		{"CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, 6.1, 6.1},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0, 0, 0},
		// Temporal metrics lower the score.
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:U/RL:O/RC:U", 9.8, 7.8, 7.8},
		// Environmental metrics: the attack needs physical access here.
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/MAV:P", 9.8, 9.8, 6.8},
		// A Changed Modified Scope. CVSS v3.0 and v3.1 use different
		// equations for it, so the same metrics give different scores.
		{"CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:N/I:N/A:L/RL:W/RC:U/CR:M/IR:H/AR:L/MAV:A/MAC:H/MPR:H/MS:C/MC:L/MI:H", 4.1, 3.7, 6.9},
		{"CVSS:3.0/AV:N/AC:L/PR:H/UI:N/S:C/C:N/I:N/A:L/RL:W/RC:U/CR:M/IR:H/AR:L/MAV:A/MAC:H/MPR:H/MS:C/MC:L/MI:H", 4.1, 3.7, 6.8},
	}
	for _, tc := range cases {
		base, temporal, environmental, ok := cvssV3Scores(tc.vector)
		if !ok || base != tc.base || temporal != tc.temporal || environmental != tc.environmental {
			t.Errorf("cvssV3Scores(%q) = (%v, %v, %v, %v), want (%v, %v, %v, true)",
				tc.vector, base, temporal, environmental, ok, tc.base, tc.temporal, tc.environmental)
		}
	}
}

// TestSeverityUsesTheMostRefinedScore checks that a vector is rated by the
// score that includes its Temporal/Threat and Environmental metrics, in every
// CVSS version alike.
func TestSeverityUsesTheMostRefinedScore(t *testing.T) {
	cases := []struct {
		vector string
		want   Severity
	}{
		// v3.1: Base 9.8 is critical. Temporal 7.8 is high. Environmental 6.8 is medium.
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", SeverityCritical},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:U/RL:O/RC:U", SeverityHigh},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/MAV:P", SeverityMedium},
		// "X" means Not Defined. It must not change the rating.
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:X/RL:X/RC:X/MAV:X", SeverityCritical},
		// v3.x accepts the metrics in any order.
		{"CVSS:3.1/A:H/I:H/C:H/S:U/UI:N/PR:N/AC:L/AV:N", SeverityCritical},
		// v2.0: bare and with a prefix. Base 7.8 is high. Temporal 6.4 is medium.
		{"AV:N/AC:L/Au:N/C:N/I:N/A:C", SeverityHigh},
		{"CVSS:2.0/AV:N/AC:L/Au:N/C:N/I:N/A:C", SeverityHigh},
		{"AV:N/AC:L/Au:N/C:N/I:N/A:C/E:F/RL:OF/RC:C", SeverityMedium},
		// v2.0 has no ratings of its own. A 10.0 is rated like a v3 10.0.
		{"AV:N/AC:L/Au:N/C:C/I:C/A:C", SeverityCritical},
		// v4.0: Base 9.3 is critical. With E:U it is high.
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", SeverityCritical},
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U", SeverityHigh},
		// Plain numbers and labels still work.
		{"9.8", SeverityCritical},
		{" 7 ", SeverityHigh},
		{"0.0", SeverityInfo},
		{"Moderate", SeverityMedium},
	}
	for _, tc := range cases {
		if got, ok := SeverityFromCVSSScore(tc.vector); !ok || got != tc.want {
			t.Errorf("SeverityFromCVSSScore(%q) = (%q, %v), want (%q, true)", tc.vector, got, ok, tc.want)
		}
	}
}

// TestInvalidCVSSInputIsRefused checks that input with no defined score gives
// no severity. A guessed severity would be wrong data.
func TestInvalidCVSSInputIsRefused(t *testing.T) {
	const v2 = "AV:N/AC:L/Au:N/C:P/I:P/A:P"
	const v3 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	const v4 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
	for name, in := range map[string]string{
		// Numbers that are not CVSS scores.
		"not a number":    "NaN",
		"infinity":        "Inf",
		"exponent":        "1e1",
		"hexadecimal":     "0x1p3",
		"negative zero":   "-0",
		"above the scale": "10.1",
		// Vectors.
		"unknown version":          "CVSS:3.2/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		"lowercase prefix":         "cvss:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		"v3 missing base metric":   "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",
		"v3 repeated metric":       "CVSS:3.1/AV:N/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		"v3 unknown metric":        v3 + "/ZZ:Q",
		"v3 unknown value":         v3 + "/E:Q",
		"v3 trailing slash":        v3 + "/",
		"v3 segment with no colon": v3 + "/garbage",
		"v3 lowercase value":       "CVSS:3.1/AV:n/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		"v2 wrong order":           "AC:L/AV:N/Au:N/C:P/I:P/A:P",
		"v2 repeated metric":       v2 + "/E:F/E:H",
		"v2 unknown value":         "AV:N/AC:L/Au:N/C:H/I:P/A:P",
		"v2 missing base metric":   "AV:N/AC:L/Au:N/C:P/I:P",
		"v4 wrong order":           "CVSS:4.0/AC:L/AV:N/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
		"v4 repeated metric":       "CVSS:4.0/AV:N/AV:P/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
		"v4 unknown metric":        v4 + "/ZZ:Q",
		"v4 unknown value":         v4 + "/U:Purple",
		"v4 S only fits MSI/MSA":   v4 + "/MSC:S",
		"v4 segment with no colon": v4 + "/garbage",
	} {
		if sev, ok := SeverityFromCVSSScore(in); ok {
			t.Errorf("%s: SeverityFromCVSSScore(%q) = %q, want it refused", name, in, sev)
		}
	}
	if sev, ok := SeverityFromCVSSFloat(nan()); ok {
		t.Errorf("SeverityFromCVSSFloat(NaN) = %q, want it refused", sev)
	}
}

// nan returns a NaN without a constant division by zero, which Go refuses to
// compile.
func nan() float64 {
	zero := 0.0
	return zero / zero
}
