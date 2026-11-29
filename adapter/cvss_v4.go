// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package adapter

import (
	"fmt"
	"math"
	"strings"
)

// This file implements the official FIRST.org CVSS v4.0 scoring algorithm
// (Section 8: MacroVector Equivalence Classes and severity distance
// interpolation) so CVSS:4.0/... vectors produce exact standard scores and
// qualitative ratings rather than heuristic approximations (#94, #98).

// requiredCVSSV4BaseMetrics lists the 11 mandatory CVSS v4.0 base metrics.
var requiredCVSSV4BaseMetrics = []string{
	"AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA",
}

// cvssV4Score computes the official FIRST.org CVSS v4.0 numeric score in
// [0.0, 10.0] from a "CVSS:4.0/..." vector string.
//
// The score includes the Threat and Environmental metrics when the vector
// has them (CVSS-BT, CVSS-BE, CVSS-BTE in the words of the specification).
// The vector is read strictly through cvssV4Grammar.
func cvssV4Score(vector string) (float64, bool) {
	raw, ok := cvssV4Grammar.parse(vector)
	if !ok {
		return 0, false
	}
	eff := make(map[string]string, 16)
	for _, k := range requiredCVSSV4BaseMetrics {
		val := raw[k]
		if _, ok := cvssV4Levels[k][val]; !ok || val == "S" {
			return 0, false
		}
		// Apply Modified Base Metrics (MAV..MSA) when present and not "X".
		if mod := raw["M"+k]; mod != "" && mod != "X" {
			if _, ok := cvssV4Levels[k][mod]; !ok {
				return 0, false
			}
			val = mod
		}
		eff[k] = val
	}
	for _, k := range []string{"CR", "IR", "AR"} {
		val := raw[k]
		if val == "" || val == "X" {
			val = "H"
		}
		if _, ok := cvssV4Levels[k][val]; !ok {
			return 0, false
		}
		eff[k] = val
	}
	eVal := raw["E"]
	if eVal == "" || eVal == "X" {
		eVal = "A"
	}
	if _, ok := cvssV4Levels["E"][eVal]; !ok {
		return 0, false
	}
	eff["E"] = eVal

	// If every Vulnerable and Subsequent impact metric is None ("N"), score is 0.0.
	if eff["VC"] == "N" && eff["VI"] == "N" && eff["VA"] == "N" &&
		eff["SC"] == "N" && eff["SI"] == "N" && eff["SA"] == "N" {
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

	// Find the maximal composed vector whose metrics are all >= eff's metrics
	// (meaning level(eff[m]) >= level(maxVec[m]) for every metric m).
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

func deriveCVSSV4MacroVector(m map[string]string) (eq1, eq2, eq3, eq4, eq5, eq6 int) {
	switch {
	case m["AV"] == "N" && m["PR"] == "N" && m["UI"] == "N":
		eq1 = 0
	case (m["AV"] == "N" || m["PR"] == "N" || m["UI"] == "N") && m["AV"] != "P":
		eq1 = 1
	default:
		eq1 = 2
	}
	if m["AC"] != "L" || m["AT"] != "N" {
		eq2 = 1
	}
	switch {
	case m["VC"] == "H" && m["VI"] == "H":
		eq3 = 0
	case m["VC"] == "H" || m["VI"] == "H" || m["VA"] == "H":
		eq3 = 1
	default:
		eq3 = 2
	}
	switch {
	case m["SI"] == "S" || m["SA"] == "S":
		eq4 = 0
	case m["SC"] == "H" || m["SI"] == "H" || m["SA"] == "H":
		eq4 = 1
	default:
		eq4 = 2
	}
	eq5 = cvssV4Levels["E"][m["E"]]
	if (m["CR"] == "H" && m["VC"] == "H") || (m["IR"] == "H" && m["VI"] == "H") || (m["AR"] == "H" && m["VA"] == "H") {
		eq6 = 0
	} else {
		eq6 = 1
	}
	return eq1, eq2, eq3, eq4, eq5, eq6
}

func cvssV4AvailableDistanceEQ3EQ6(baseVal float64, eq1, eq2, eq3, eq4, eq5, eq6 int) (float64, bool) {
	switch {
	case eq3 == 1 && eq6 == 1, eq3 == 0 && eq6 == 1:
		v, ok := cvssV4Lookup[fmt.Sprintf("%d%d%d%d%d%d", eq1, eq2, eq3+1, eq4, eq5, eq6)]
		return baseVal - v, ok
	case eq3 == 1 && eq6 == 0:
		v, ok := cvssV4Lookup[fmt.Sprintf("%d%d%d%d%d%d", eq1, eq2, eq3, eq4, eq5, eq6+1)]
		return baseVal - v, ok
	case eq3 == 0 && eq6 == 0:
		vLeft, okL := cvssV4Lookup[fmt.Sprintf("%d%d%d%d%d%d", eq1, eq2, eq3, eq4, eq5, eq6+1)]
		vRight, okR := cvssV4Lookup[fmt.Sprintf("%d%d%d%d%d%d", eq1, eq2, eq3+1, eq4, eq5, eq6)]
		if !okL && !okR {
			return 0, false
		}
		return baseVal - math.Max(vLeft, vRight), true
	default:
		return 0, false
	}
}

func findCVSSV4SeverityDistance(eff map[string]string, eq1, eq2, eq3, eq4, eq5, eq6 int) map[string]int {
	for _, s1 := range cvssV4MaxEQ1[eq1] {
		for _, s2 := range cvssV4MaxEQ2[eq2] {
			for _, s36 := range cvssV4MaxEQ3EQ6[[2]int{eq3, eq6}] {
				for _, s4 := range cvssV4MaxEQ4[eq4] {
					for _, s5 := range cvssV4MaxEQ5[eq5] {
						maxMap := parseCVSSVector("CVSS:4.0/" + strings.Join([]string{s1, s2, s36, s4, s5}, "/"))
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
