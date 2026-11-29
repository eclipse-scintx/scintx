// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package adapter

import "strings"

// This file reads CVSS vector strings strictly. One reader serves CVSS v2.0,
// v3.0, v3.1, and v4.0. Each version describes its vector string in a
// cvssGrammar, and the reader refuses every string the grammar does not allow.
//
// Why strict: a vector with a repeated metric, an unknown metric, or a value
// that does not exist has no defined score. Guessing one would report a
// severity that the specification does not give. A refused vector yields no
// severity from that vector, and the caller falls back to other data.

// cvssMetric is one metric of a vector string: its short name and the values
// the specification allows for it.
type cvssMetric struct {
	key    string
	values []string
}

// cvssGrammar describes the vector string of one CVSS version.
type cvssGrammar struct {
	// prefixes are the allowed first segments, such as "CVSS:3.1".
	prefixes []string
	// bare allows a vector with no prefix segment. Only CVSS v2.0 has this:
	// its specification defines no prefix at all.
	bare bool
	// metrics lists every metric in the order of the specification.
	metrics []cvssMetric
	// mandatory is the number of leading metrics that must be present. These
	// are the Base metrics.
	mandatory int
	// fixedOrder requires the metrics to appear in the order of the
	// specification. CVSS v2.0 and v4.0 require it. CVSS v3.x accepts any
	// order.
	fixedOrder bool
}

// metric is a short way to write one cvssMetric. values is a space-separated
// list.
func metric(key, values string) cvssMetric {
	return cvssMetric{key: key, values: strings.Fields(values)}
}

// parse reads vector and returns its metrics as a map from name to value.
// Metrics that the vector leaves out are absent from the map.
//
// It reports false when the vector breaks the grammar:
//   - the prefix is missing or not one of the allowed prefixes,
//   - a segment is not "NAME:VALUE",
//   - a metric name or a value is unknown (both are case sensitive),
//   - a metric appears twice,
//   - the metrics are out of order and the version fixes the order,
//   - a mandatory (Base) metric is missing.
func (g cvssGrammar) parse(vector string) (map[string]string, bool) {
	parts := strings.Split(vector, "/")
	if g.hasPrefix(parts[0]) {
		parts = parts[1:]
	} else if !g.bare {
		return nil, false
	}

	out := make(map[string]string, len(parts))
	last := -1
	for _, part := range parts {
		key, value, ok := strings.Cut(part, ":")
		if !ok {
			return nil, false
		}
		index := g.indexOf(key)
		if index < 0 || !contains(g.metrics[index].values, value) {
			return nil, false
		}
		if _, repeated := out[key]; repeated {
			return nil, false
		}
		if g.fixedOrder && index < last {
			return nil, false
		}
		out[key], last = value, index
	}

	for _, m := range g.metrics[:g.mandatory] {
		if _, present := out[m.key]; !present {
			return nil, false
		}
	}
	return out, true
}

// hasPrefix reports whether segment is one of the allowed prefixes.
func (g cvssGrammar) hasPrefix(segment string) bool {
	return contains(g.prefixes, segment)
}

// indexOf returns the position of the metric named key, or -1.
func (g cvssGrammar) indexOf(key string) int {
	for i, m := range g.metrics {
		if m.key == key {
			return i
		}
	}
	return -1
}

// contains reports whether list holds want.
func contains(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

// anyDefined reports whether the vector sets one of keys to a real value.
// "X" (v3, v4) and "ND" (v2) both mean Not Defined, which is the same as
// leaving the metric out.
func anyDefined(m map[string]string, keys ...string) bool {
	for _, key := range keys {
		if v := m[key]; v != "" && v != "X" && v != "ND" {
			return true
		}
	}
	return false
}

// parseCVSSVector splits a vector string into its metrics without checking
// them. It is only for vectors written in this package, such as the maximal
// vectors of the CVSS v4.0 tables. Provider data goes through
// cvssGrammar.parse.
func parseCVSSVector(vector string) map[string]string {
	parts := strings.Split(vector, "/")
	out := make(map[string]string, len(parts))
	for _, p := range parts[1:] {
		if k, v, ok := strings.Cut(p, ":"); ok {
			out[k] = v
		}
	}
	return out
}
