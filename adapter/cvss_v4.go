// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package adapter

import (
	"fmt"
	"math"
	"strings"
)

// cvssV4Score computes the official FIRST.org CVSS v4.0 numeric score in
// [0.0, 10.0] from a "CVSS:4.0/..." vector string (#94, #98). It follows
// section 8 of the specification: MacroVector Equivalence Classes and
// severity distance interpolation. The result is the exact standard score.
//
// The score includes the Threat and Environmental metrics when the vector
// has them (CVSS-BT, CVSS-BE, CVSS-BTE in the words of the specification).
// The vector is read strictly through cvssV4Grammar.
func cvssV4Score(vector string) (float64, bool) {
	raw, ok := cvssV4Grammar.parse(vector)
	if !ok {
		return 0, false
	}
	eff, ok := effectiveCVSSV4Metrics(raw)
	if !ok {
		return 0, false
	}
	if cvssV4HasNoImpact(eff) {
		return 0.0, true
	}

	eq1, eq2, eq3, eq4, eq5, eq6 := deriveCVSSV4MacroVector(eff)
	macro := fmt.Sprintf("%d%d%d%d%d%d", eq1, eq2, eq3, eq4, eq5, eq6)
	baseVal, ok := cvssV4Lookup[macro]
	if !ok {
		return 0, false
	}

	// Compute the next-lower MacroVector score in each equivalence dimension.
	nextEQ1, ok1 := cvssV4Lookup[fmt.Sprintf("%d%d%d%d%d%d", eq1+1, eq2, eq3, eq4, eq5, eq6)]
	nextEQ2, ok2 := cvssV4Lookup[fmt.Sprintf("%d%d%d%d%d%d", eq1, eq2+1, eq3, eq4, eq5, eq6)]
	nextEQ4, ok4 := cvssV4Lookup[fmt.Sprintf("%d%d%d%d%d%d", eq1, eq2, eq3, eq4+1, eq5, eq6)]
	nextEQ5, ok5 := cvssV4Lookup[fmt.Sprintf("%d%d%d%d%d%d", eq1, eq2, eq3, eq4, eq5+1, eq6)]
	availEQ36, ok36 := cvssV4AvailableDistanceEQ3EQ6(baseVal, eq1, eq2, eq3, eq4, eq5, eq6)

	dist := findCVSSV4SeverityDistance(eff, eq1, eq2, eq3, eq4, eq5, eq6)
	if dist == nil {
		return baseVal, true
	}

	var sumNormalized float64
	var count int
	accumulateProp := func(avail float64, valid bool, sd int, maxDepth float64) {
		if !valid || avail < 0 {
			return
		}
		count++
		sumNormalized += avail * (float64(sd) / maxDepth)
	}
	accumulateProp(baseVal-nextEQ1, ok1, dist["AV"]+dist["PR"]+dist["UI"], cvssV4MaxDepthEQ1[eq1])
	accumulateProp(baseVal-nextEQ2, ok2, dist["AC"]+dist["AT"], cvssV4MaxDepthEQ2[eq2])
	accumulateProp(availEQ36, ok36, dist["VC"]+dist["VI"]+dist["VA"]+dist["CR"]+dist["IR"]+dist["AR"], cvssV4MaxDepthEQ3EQ6[[2]int{eq3, eq6}])
	accumulateProp(baseVal-nextEQ4, ok4, dist["SC"]+dist["SI"]+dist["SA"], cvssV4MaxDepthEQ4[eq4])
	accumulateProp(baseVal-nextEQ5, ok5, dist["E"], cvssV4MaxDepthEQ5[eq5])

	var meanDist float64
	if count > 0 {
		meanDist = sumNormalized / float64(count)
	}
	score := math.Max(0.0, math.Min(10.0, baseVal-meanDist))
	return math.Round((score+1e-9)*10.0) / 10.0, true
}

// effectiveCVSSV4Metrics returns the metric values that the equations use:
//   - a Modified Base metric (MAV..MSA) replaces its Base metric when the
//     vector defines it,
//   - a Security Requirement (CR, IR, AR) that is Not Defined counts as High,
//   - an Exploit Maturity (E) that is Not Defined counts as Attacked.
//
// It reports false when a value has no severity level in cvssV4Levels.
// "S" (Safety) is refused on a Base metric: only MSI and MSA may hold it.
func effectiveCVSSV4Metrics(raw map[string]string) (map[string]string, bool) {
	eff := make(map[string]string, 16)
	for _, base := range cvssV4Grammar.base {
		k := base.key
		val := raw[k]
		if _, ok := cvssV4Levels[k][val]; !ok || val == "S" {
			return nil, false
		}
		if mod := raw["M"+k]; mod != "" && mod != "X" {
			if _, ok := cvssV4Levels[k][mod]; !ok {
				return nil, false
			}
			val = mod
		}
		eff[k] = val
	}
	for k, notDefined := range map[string]string{"CR": "H", "IR": "H", "AR": "H", "E": "A"} {
		val := raw[k]
		if val == "" || val == "X" {
			val = notDefined
		}
		if _, ok := cvssV4Levels[k][val]; !ok {
			return nil, false
		}
		eff[k] = val
	}
	return eff, true
}

// cvssV4HasNoImpact reports whether every impact metric of the Vulnerable
// and of the Subsequent System is None. Such a vector scores 0.0.
func cvssV4HasNoImpact(eff map[string]string) bool {
	return eff["VC"] == "N" && eff["VI"] == "N" && eff["VA"] == "N" &&
		eff["SC"] == "N" && eff["SI"] == "N" && eff["SA"] == "N"
}

// findCVSSV4SeverityDistance returns, for each metric, how many severity
// levels eff lies below a maximal vector of its MacroVector. The maximal
// vector is composed from one highest-severity vector of each Equivalence
// Class. The first composition that is at least as severe as eff in every
// metric is used. It returns nil when there is none.
func findCVSSV4SeverityDistance(eff map[string]string, eq1, eq2, eq3, eq4, eq5, eq6 int) map[string]int {
	for _, s1 := range cvssV4MaxEQ1[eq1] {
		for _, s2 := range cvssV4MaxEQ2[eq2] {
			for _, s36 := range cvssV4MaxEQ3EQ6[[2]int{eq3, eq6}] {
				for _, s4 := range cvssV4MaxEQ4[eq4] {
					for _, s5 := range cvssV4MaxEQ5[eq5] {
						maxMap := parseTrustedCVSSVector("CVSS:4.0/" + strings.Join([]string{s1, s2, s36, s4, s5}, "/"))
						dist := make(map[string]int, len(maxMap))
						valid := true
						for k, maxV := range maxMap {
							d := cvssV4Levels[k][eff[k]] - cvssV4Levels[k][maxV]
							if d < 0 {
								valid = false
								break
							}
							dist[k] = d
						}
						if valid {
							return dist
						}
					}
				}
			}
		}
	}
	return nil
}
