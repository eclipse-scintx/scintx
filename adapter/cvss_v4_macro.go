// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package adapter

import (
	"fmt"
	"math"
)

// This file derives the MacroVector of a CVSS v4.0 vector (section 8.2 of
// the specification).

// deriveCVSSV4MacroVector returns the level of the metrics m in each of the
// six Equivalence Classes EQ1 to EQ6. Level 0 is the most severe.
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

// cvssV4AvailableDistanceEQ3EQ6 returns how far the score can drop from
// baseVal to the next lower MacroVector in EQ3 and EQ6. The two classes are
// not independent, so they are stepped together. It reports false when no
// lower MacroVector exists.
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
