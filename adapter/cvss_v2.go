// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package adapter

import "math"

// This file scores CVSS v2.0 vector strings with the equations of the
// FIRST.org "A Complete Guide to the Common Vulnerability Scoring System
// Version 2.0" (section 3.2).
//
// Old advisories carry only a v2.0 vector. Without this file they would get
// no severity.

// cvssV2Grammar is the vector string of CVSS v2.0 (section 2.4). The order is
// fixed.
//
// The specification defines no prefix, so a bare "AV:N/AC:L/..." vector is
// the standard form. Some sources add "CVSS:2.0/" in the style of later
// versions. Both are read.
var cvssV2Grammar = cvssGrammar{
	prefixes:   []string{"CVSS:2.0"},
	bare:       true,
	fixedOrder: true,
	base: []cvssMetric{
		metric("AV", "L A N"), metric("AC", "H M L"), metric("Au", "M S N"),
		metric("C", "N P C"), metric("I", "N P C"), metric("A", "N P C"),
	},
	optional: []cvssMetric{
		metric("E", "U POC F H ND"), metric("RL", "OF TF W U ND"), metric("RC", "UC UR C ND"),
		metric("CDP", "N L LM MH H ND"), metric("TD", "N L M H ND"),
		metric("CR", "L M H ND"), metric("IR", "L M H ND"), metric("AR", "L M H ND"),
	},
}

// The Temporal and the Environmental metrics of CVSS v2.0 (sections 2.2 and
// 2.3).
var (
	cvssV2TemporalMetrics      = []string{"E", "RL", "RC"}
	cvssV2EnvironmentalMetrics = []string{"CDP", "TD", "CR", "IR", "AR"}
)

// Metric weights of CVSS v2.0 (section 3.2). "" and "ND" both mean Not
// Defined.
var (
	cvssV2AccessVector     = map[string]float64{"L": 0.395, "A": 0.646, "N": 1.0}
	cvssV2AccessComplexity = map[string]float64{"H": 0.35, "M": 0.61, "L": 0.71}
	cvssV2Authentication   = map[string]float64{"M": 0.45, "S": 0.56, "N": 0.704}
	cvssV2Impact           = map[string]float64{"N": 0, "P": 0.275, "C": 0.660}
	cvssV2Exploitability   = map[string]float64{"": 1, "ND": 1, "U": 0.85, "POC": 0.9, "F": 0.95, "H": 1}
	cvssV2RemediationLevel = map[string]float64{"": 1, "ND": 1, "OF": 0.87, "TF": 0.90, "W": 0.95, "U": 1}
	cvssV2ReportConfidence = map[string]float64{"": 1, "ND": 1, "UC": 0.90, "UR": 0.95, "C": 1}
	cvssV2CollateralDamage = map[string]float64{"": 0, "ND": 0, "N": 0, "L": 0.1, "LM": 0.3, "MH": 0.4, "H": 0.5}
	cvssV2TargetDistrib    = map[string]float64{"": 1, "ND": 1, "N": 0, "L": 0.25, "M": 0.75, "H": 1}
	cvssV2Requirement      = map[string]float64{"": 1, "ND": 1, "L": 0.5, "M": 1, "H": 1.51}
)

// cvssV2Score returns the score that rates a CVSS v2.0 vector (see
// mostRefinedScore). It reports false for a vector that breaks the vector
// string rules.
func cvssV2Score(vector string) (float64, bool) {
	base, temporal, environmental, ok := cvssV2Scores(vector)
	if !ok {
		return 0, false
	}
	m, _ := cvssV2Grammar.parse(vector)
	return mostRefinedScore(m, cvssV2TemporalMetrics, cvssV2EnvironmentalMetrics, base, temporal, environmental), true
}

// cvssV2Scores computes the Base, Temporal, and Environmental scores of a
// CVSS v2.0 vector.
func cvssV2Scores(vector string) (base, temporal, environmental float64, ok bool) {
	m, ok := cvssV2Grammar.parse(vector)
	if !ok {
		return 0, 0, 0, false
	}
	c, i, a := cvssV2Impact[m["C"]], cvssV2Impact[m["I"]], cvssV2Impact[m["A"]]
	exploitability := 20 * cvssV2AccessVector[m["AV"]] * cvssV2AccessComplexity[m["AC"]] * cvssV2Authentication[m["Au"]]
	timeFactor := cvssV2Exploitability[m["E"]] * cvssV2RemediationLevel[m["RL"]] * cvssV2ReportConfidence[m["RC"]]

	// Base and Temporal scores (sections 3.2.1 and 3.2.2).
	base = cvssV2Base(10.41*(1-(1-c)*(1-i)*(1-a)), exploitability)
	temporal = cvssV2Round(base * timeFactor)

	// Environmental score (section 3.2.3). The Security Requirements weigh
	// each impact. The Temporal score is then recomputed from that adjusted
	// impact.
	adjustedImpact := math.Min(10, 10.41*(1-
		(1-c*cvssV2Requirement[m["CR"]])*
			(1-i*cvssV2Requirement[m["IR"]])*
			(1-a*cvssV2Requirement[m["AR"]])))
	adjustedTemporal := cvssV2Round(cvssV2Base(adjustedImpact, exploitability) * timeFactor)
	environmental = cvssV2Round(
		(adjustedTemporal + (10-adjustedTemporal)*cvssV2CollateralDamage[m["CDP"]]) * cvssV2TargetDistrib[m["TD"]])

	return cvssV2FinalScore(base), cvssV2FinalScore(temporal), cvssV2FinalScore(environmental), true
}

// cvssV2FinalScore holds a finished score at 0. A score lies in [0.0, 10.0],
// but the equations can go slightly below 0.
//
// Only the three scores that cvssV2Scores returns are held. A value inside
// the equations stays as it is, because the next equation is defined on it.
func cvssV2FinalScore(score float64) float64 {
	return math.Max(0, score)
}

// cvssV2Base is the Base equation. No impact means a score of 0.
//
// With low Security Requirements the adjusted impact can be so small that
// this equation goes below 0. The value is passed on as it is (see
// cvssV2FinalScore).
func cvssV2Base(impact, exploitability float64) float64 {
	if impact == 0 {
		return 0
	}
	return cvssV2Round((0.6*impact + 0.4*exploitability - 1.5) * 1.176)
}

// cvssV2Round rounds x to one decimal, with halves rounded up
// ("round_to_1_decimal" in the specification). x is first rounded to six
// decimals, so a floating-point error such as 6.449999999 does not turn a
// half into a round down.
func cvssV2Round(x float64) float64 {
	return math.Floor(math.Round(x*1e6)/1e5+0.5) / 10
}
