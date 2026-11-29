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
// A vector has up to three scores: Base, Temporal, and Environmental. Each
// one refines the one before it. cvssV3Score returns the most refined score
// that the vector defines. CVSS v4.0 works the same way (see cvss_v4.go), so
// both versions treat a provider's Temporal/Threat and Environmental metrics
// alike.

// cvssV3Grammar is the vector string of CVSS v3.0 and v3.1 (section 6,
// Table 15). The first eight metrics are the Base metrics. The order is free:
// the specification asks readers to accept the metrics in any order.
var cvssV3Grammar = cvssGrammar{
	prefixes:  []string{"CVSS:3.0", "CVSS:3.1"},
	mandatory: 8,
	metrics: []cvssMetric{
		metric("AV", "N A L P"), metric("AC", "L H"), metric("PR", "N L H"), metric("UI", "N R"),
		metric("S", "U C"), metric("C", "H L N"), metric("I", "H L N"), metric("A", "H L N"),
		metric("E", "X H F P U"), metric("RL", "X U W T O"), metric("RC", "X C R U"),
		metric("CR", "X H M L"), metric("IR", "X H M L"), metric("AR", "X H M L"),
		metric("MAV", "X N A L P"), metric("MAC", "X L H"), metric("MPR", "X N L H"), metric("MUI", "X N R"),
		metric("MS", "X U C"), metric("MC", "X H L N"), metric("MI", "X H L N"), metric("MA", "X H L N"),
	},
}

// Metric weights of CVSS v3.x (section 7.4). Privileges Required is not
// here: its weight depends on Scope, see cvssV3Exploitability.
var (
	cvssV3AttackVector     = map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
	cvssV3AttackComplexity = map[string]float64{"L": 0.77, "H": 0.44}
	cvssV3UserInteraction  = map[string]float64{"N": 0.85, "R": 0.62}
	cvssV3Impact           = map[string]float64{"H": 0.56, "L": 0.22, "N": 0.0}
	cvssV3ExploitMaturity  = map[string]float64{"": 1, "X": 1, "H": 1, "F": 0.97, "P": 0.94, "U": 0.91}
	cvssV3RemediationLevel = map[string]float64{"": 1, "X": 1, "U": 1, "W": 0.97, "T": 0.96, "O": 0.95}
	cvssV3ReportConfidence = map[string]float64{"": 1, "X": 1, "C": 1, "R": 0.96, "U": 0.92}
	cvssV3Requirement      = map[string]float64{"": 1, "X": 1, "H": 1.5, "M": 1, "L": 0.5}
)

// cvssV3Score returns the score of a "CVSS:3.0/..." or "CVSS:3.1/..." vector.
// It is the Environmental score when the vector defines an Environmental
// metric, else the Temporal score when it defines a Temporal metric, else the
// Base score. It reports false for a vector that breaks the vector string
// rules.
func cvssV3Score(vector string) (float64, bool) {
	base, temporal, environmental, ok := cvssV3Scores(vector)
	if !ok {
		return 0, false
	}
	m, _ := cvssV3Grammar.parse(vector)
	switch {
	case anyDefined(m, "CR", "IR", "AR", "MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA"):
		return environmental, true
	case anyDefined(m, "E", "RL", "RC"):
		return temporal, true
	default:
		return base, true
	}
}

// cvssV3Scores computes the Base, Temporal, and Environmental scores of a
// CVSS v3.x vector.
func cvssV3Scores(vector string) (base, temporal, environmental float64, ok bool) {
	m, ok := cvssV3Grammar.parse(vector)
	if !ok {
		return 0, 0, 0, false
	}
	// The Temporal metrics scale both the Base and the Environmental score.
	timeFactor := cvssV3ExploitMaturity[m["E"]] * cvssV3RemediationLevel[m["RL"]] * cvssV3ReportConfidence[m["RC"]]

	// Base score (section 7.1).
	iss := 1 - (1-cvssV3Impact[m["C"]])*(1-cvssV3Impact[m["I"]])*(1-cvssV3Impact[m["A"]])
	impact := 6.42 * iss
	if m["S"] == "C" {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	base = cvssV3Combine(impact, cvssV3Exploitability(m["AV"], m["AC"], m["PR"], m["UI"], m["S"]), m["S"])

	// Temporal score (section 7.2).
	temporal = cvssV3Roundup(base * timeFactor)

	// Environmental score (section 7.3). Each Modified metric replaces its
	// Base metric when it is defined.
	mod := func(key string) string {
		if v := m["M"+key]; v != "" && v != "X" {
			return v
		}
		return m[key]
	}
	miss := math.Min(0.915, 1-
		(1-cvssV3Requirement[m["CR"]]*cvssV3Impact[mod("C")])*
			(1-cvssV3Requirement[m["IR"]]*cvssV3Impact[mod("I")])*
			(1-cvssV3Requirement[m["AR"]]*cvssV3Impact[mod("A")]))
	modImpact := 6.42 * miss
	if mod("S") == "C" {
		// The two versions differ in this one term. CVSS v3.0 uses
		// (MISS - 0.02)^15. CVSS v3.1 uses (MISS * 0.9731 - 0.02)^13.
		term := math.Pow(miss-0.02, 15)
		if strings.HasPrefix(vector, "CVSS:3.1/") {
			term = math.Pow(miss*0.9731-0.02, 13)
		}
		modImpact = 7.52*(miss-0.029) - 3.25*term
	}
	modExploitability := cvssV3Exploitability(mod("AV"), mod("AC"), mod("PR"), mod("UI"), mod("S"))
	environmental = cvssV3Roundup(cvssV3Combine(modImpact, modExploitability, mod("S")) * timeFactor)

	return base, temporal, environmental, true
}

// cvssV3Exploitability is the Exploitability sub score. The weight of
// Privileges Required is higher when Scope is Changed.
func cvssV3Exploitability(av, ac, pr, ui, scope string) float64 {
	privileges := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}[pr]
	if scope == "C" {
		privileges = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.50}[pr]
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
