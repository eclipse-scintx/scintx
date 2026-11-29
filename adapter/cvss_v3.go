// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package adapter

import (
	"math"
	"strings"
)

// This file scores CVSS v3.0 and v3.1 vector strings with the equations of
// the FIRST.org specifications (section 7 in both documents).
//
// cvssV3Score returns the most refined score that the vector defines. CVSS
// v4.0 works the same way (see cvss_v4.go), so both versions treat a
// provider's Temporal/Threat and Environmental metrics alike.

// cvssV3Grammar is the vector string of CVSS v3.0 and v3.1 (section 6,
// Table 15). The order is free: the specification asks readers to accept the
// metrics in any order.
var cvssV3Grammar = cvssGrammar{
	prefixes: []string{"CVSS:3.0", "CVSS:3.1"},
	base: []cvssMetric{
		metric("AV", "N A L P"), metric("AC", "L H"), metric("PR", "N L H"), metric("UI", "N R"),
		metric("S", "U C"), metric("C", "H L N"), metric("I", "H L N"), metric("A", "H L N"),
	},
	optional: []cvssMetric{
		metric("E", "X H F P U"), metric("RL", "X U W T O"), metric("RC", "X C R U"),
		metric("CR", "X H M L"), metric("IR", "X H M L"), metric("AR", "X H M L"),
		metric("MAV", "X N A L P"), metric("MAC", "X L H"), metric("MPR", "X N L H"), metric("MUI", "X N R"),
		metric("MS", "X U C"), metric("MC", "X H L N"), metric("MI", "X H L N"), metric("MA", "X H L N"),
	},
}

// The Temporal and the Environmental metrics of CVSS v3.x (sections 3 and 4).
var (
	cvssV3TemporalMetrics      = []string{"E", "RL", "RC"}
	cvssV3EnvironmentalMetrics = []string{"CR", "IR", "AR", "MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA"}
)

// Metric weights of CVSS v3.x (section 7.4). Privileges Required has two
// tables: its weight is higher when Scope is Changed.
var (
	cvssV3AttackVector        = map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
	cvssV3AttackComplexity    = map[string]float64{"L": 0.77, "H": 0.44}
	cvssV3PrivilegesUnchanged = map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	cvssV3PrivilegesChanged   = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.50}
	cvssV3UserInteraction     = map[string]float64{"N": 0.85, "R": 0.62}
	cvssV3Impact              = map[string]float64{"H": 0.56, "L": 0.22, "N": 0.0}
	cvssV3ExploitMaturity     = map[string]float64{"": 1, "X": 1, "H": 1, "F": 0.97, "P": 0.94, "U": 0.91}
	cvssV3RemediationLevel    = map[string]float64{"": 1, "X": 1, "U": 1, "W": 0.97, "T": 0.96, "O": 0.95}
	cvssV3ReportConfidence    = map[string]float64{"": 1, "X": 1, "C": 1, "R": 0.96, "U": 0.92}
	cvssV3Requirement         = map[string]float64{"": 1, "X": 1, "H": 1.5, "M": 1, "L": 0.5}
)

// cvssV3Score returns the score that rates a "CVSS:3.0/..." or "CVSS:3.1/..."
// vector (see mostRefinedScore). It reports false for a vector that breaks
// the vector string rules.
func cvssV3Score(vector string) (float64, bool) {
	base, temporal, environmental, ok := cvssV3Scores(vector)
	if !ok {
		return 0, false
	}
	m, _ := cvssV3Grammar.parse(vector)
	return mostRefinedScore(m, cvssV3TemporalMetrics, cvssV3EnvironmentalMetrics, base, temporal, environmental), true
}

// cvssV3Scores computes the Base, Temporal, and Environmental scores of a
// CVSS v3.x vector.
func cvssV3Scores(vector string) (base, temporal, environmental float64, ok bool) {
	m, ok := cvssV3Grammar.parse(vector)
	if !ok {
		return 0, 0, 0, false
	}
	// The Temporal metrics scale both the Base and the Environmental score
	// (sections 7.2 and 7.3).
	timeFactor := cvssV3ExploitMaturity[m["E"]] * cvssV3RemediationLevel[m["RL"]] * cvssV3ReportConfidence[m["RC"]]

	base = cvssV3BaseScore(m)
	temporal = cvssV3Roundup(base * timeFactor)
	environmental = cvssV3Roundup(cvssV3ModifiedBaseScore(m, strings.HasPrefix(vector, "CVSS:3.1/")) * timeFactor)
	return base, temporal, environmental, true
}

// cvssV3BaseScore is the Base score of the metrics m (section 7.1).
func cvssV3BaseScore(m map[string]string) float64 {
	iss := 1 - (1-cvssV3Impact[m["C"]])*(1-cvssV3Impact[m["I"]])*(1-cvssV3Impact[m["A"]])
	impact := 6.42 * iss
	if m["S"] == "C" {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	return cvssV3Combine(impact, cvssV3Exploitability(m["AV"], m["AC"], m["PR"], m["UI"], m["S"]), m["S"])
}

// cvssV3ModifiedBaseScore is the Environmental score of the metrics m before
// the Temporal metrics scale it (section 7.3). It is the Base equation again,
// with the Modified metrics and the Security Requirements. v31 selects the
// CVSS v3.1 form of the equation.
func cvssV3ModifiedBaseScore(m map[string]string, v31 bool) float64 {
	scope := cvssV3Modified(m, "S")
	miss := math.Min(0.915, 1-
		(1-cvssV3Requirement[m["CR"]]*cvssV3Impact[cvssV3Modified(m, "C")])*
			(1-cvssV3Requirement[m["IR"]]*cvssV3Impact[cvssV3Modified(m, "I")])*
			(1-cvssV3Requirement[m["AR"]]*cvssV3Impact[cvssV3Modified(m, "A")]))
	modImpact := 6.42 * miss
	if scope == "C" {
		modImpact = 7.52*(miss-0.029) - 3.25*cvssV3ChangedScopeTerm(miss, v31)
	}
	modExploitability := cvssV3Exploitability(
		cvssV3Modified(m, "AV"), cvssV3Modified(m, "AC"), cvssV3Modified(m, "PR"), cvssV3Modified(m, "UI"), scope)
	return cvssV3Combine(modImpact, modExploitability, scope)
}

// cvssV3Modified returns the value of the Base metric key as the Environmental
// score sees it: the Modified metric ("M" + key) when the vector defines it,
// else the Base metric itself.
func cvssV3Modified(m map[string]string, key string) string {
	if v := m["M"+key]; v != "" && v != "X" {
		return v
	}
	return m[key]
}

// cvssV3ChangedScopeTerm is the one term of the Modified Impact equation in
// which the two versions differ (section 7.3). CVSS v3.0 uses
// (MISS - 0.02)^15. CVSS v3.1 uses (MISS * 0.9731 - 0.02)^13.
func cvssV3ChangedScopeTerm(miss float64, v31 bool) float64 {
	if v31 {
		return math.Pow(miss*0.9731-0.02, 13)
	}
	return math.Pow(miss-0.02, 15)
}

// cvssV3Exploitability is the Exploitability sub score (section 7.1).
func cvssV3Exploitability(av, ac, pr, ui, scope string) float64 {
	privileges := cvssV3PrivilegesUnchanged[pr]
	if scope == "C" {
		privileges = cvssV3PrivilegesChanged[pr]
	}
	return 8.22 * cvssV3AttackVector[av] * cvssV3AttackComplexity[ac] * privileges * cvssV3UserInteraction[ui]
}

// cvssV3Combine joins the Impact and Exploitability sub scores into a score.
// No impact means a score of 0. A Changed Scope adds 8%. The score is capped
// at 10 and rounded up.
func cvssV3Combine(impact, exploitability float64, scope string) float64 {
	if impact <= 0 {
		return 0
	}
	sum := impact + exploitability
	if scope == "C" {
		sum *= 1.08
	}
	return cvssV3Roundup(math.Min(sum, 10))
}

// cvssV3Roundup returns the smallest number with one decimal that is equal to
// or higher than x. It follows the integer method of CVSS v3.1 (Appendix A),
// which avoids floating-point errors such as 4.000000001 rounding up to 4.1.
func cvssV3Roundup(x float64) float64 {
	return math.Ceil(math.Round(x*100000.0)/10000.0) / 10.0
}
