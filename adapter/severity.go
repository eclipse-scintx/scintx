// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package adapter

import (
	"math"
	"regexp"
	"strconv"
	"strings"
)

// cvssNumberRe matches a plain decimal number such as "7" or "9.8". A CVSS
// score is written this way. Other spellings that Go can read as a number
// ("NaN", "Inf", "1e1", "0x1p3", "-0") are not scores and are refused.
var cvssNumberRe = regexp.MustCompile(`^[0-9]+(\.[0-9]+)?$`)

// This file provides shared severity normalization and string deduplication
// helpers so all provider adapters map upstream severity labels, numeric CVSS
// base scores (0.0–10.0), and CVSS v3/v4 vector strings onto the standardized
// SCINTX Severity scale (#72, #98).

// ParseSeverityLabel maps common upstream severity and Linux distribution
// urgency strings ("CRITICAL", "HIGH", "MODERATE", "MEDIUM", "LOW",
// "NEGLIGIBLE", "UNIMPORTANT", "INFO", "INFORMATIONAL", "NONE") to Severity.
func ParseSeverityLabel(raw string) (Severity, bool) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "CRITICAL":
		return SeverityCritical, true
	case "HIGH":
		return SeverityHigh, true
	case "MODERATE", "MEDIUM":
		return SeverityMedium, true
	case "LOW":
		return SeverityLow, true
	case "INFO", "INFORMATIONAL", "NONE", "NEGLIGIBLE", "UNIMPORTANT":
		return SeverityInfo, true
	default:
		return "", false
	}
}

// SeverityFromCVSSScore maps a numeric CVSS base score string in [0.0, 10.0],
// a CVSS v3.0/v3.1/v4.0 vector string, or a qualitative label to Severity.
//
// It also reads CVSS v2.0 vectors, with or without the "CVSS:2.0/" prefix.
// CVSS v2.0 defines no qualitative ratings of its own, so a v2.0 score is
// rated on the same scale as v3 and v4 scores.
//
// A vector is read strictly (see cvss_vector.go). A vector that breaks the
// rules of its version gives no severity. A vector with Temporal, Threat, or
// Environmental metrics is rated by the score that includes them.
func SeverityFromCVSSScore(score string) (Severity, bool) {
	trimmed := strings.TrimSpace(score)
	if cvssNumberRe.MatchString(trimmed) {
		val, err := strconv.ParseFloat(trimmed, 64)
		if err != nil {
			return "", false
		}
		return SeverityFromCVSSFloat(val)
	}
	var scorer func(string) (float64, bool)
	switch {
	case strings.HasPrefix(trimmed, "CVSS:3.0/"), strings.HasPrefix(trimmed, "CVSS:3.1/"):
		scorer = cvssV3Score
	case strings.HasPrefix(trimmed, "CVSS:4.0/"):
		scorer = cvssV4Score
	case strings.HasPrefix(trimmed, "CVSS:2.0/"), strings.HasPrefix(trimmed, "AV:"):
		scorer = cvssV2Score
	default:
		return ParseSeverityLabel(trimmed)
	}
	if val, ok := scorer(trimmed); ok {
		return SeverityFromCVSSFloat(val)
	}
	return "", false
}

// SeverityFromCVSSFloat maps a numeric CVSS base score in [0.0, 10.0] to the
// standard CVSS v3/v4 qualitative severity ratings.
//
// A value that is not a number (NaN) is refused. Every comparison with NaN is
// false, so without this check it would fall through to the lowest rating.
func SeverityFromCVSSFloat(val float64) (Severity, bool) {
	if math.IsNaN(val) || val < 0 || val > 10 {
		return "", false
	}
	switch {
	case val >= 9.0:
		return SeverityCritical, true
	case val >= 7.0:
		return SeverityHigh, true
	case val >= 4.0:
		return SeverityMedium, true
	case val > 0.0:
		return SeverityLow, true
	default:
		return SeverityInfo, true
	}
}

// SeverityRank returns an ordinal priority for s so adapters can select the
// highest severity when an advisory provides multiple ratings (#94, #98).
func SeverityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}

// DeduplicateStrings trims whitespace from each entry, drops empty strings,
// and returns a slice containing the unique values in first-seen order (#98).
func DeduplicateStrings(values ...string) []string {
	seen := make(map[string]struct{}, len(values))
	var out []string
	for _, raw := range values {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if _, exists := seen[trimmed]; exists {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	return out
}
