// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package api

import (
	"fmt"
	"strings"
)

// This file parses the single components of a Package URL. ParsePurl in
// purl.go calls it. All values in purlComponents are percent-decoded.

// purlComponents holds the decoded components of one PURL while it is parsed.
type purlComponents struct {
	typ string
	// namespace and name are lists of path segments. A name has one segment
	// unless hasMultiSegmentName says otherwise.
	namespace  []string
	name       []string
	version    string
	qualifiers map[string]string
	subpath    []string
}

// parsePath splits "namespace/name@version" (clauses 5.6.3 to 5.6.5).
func (c *purlComponents) parsePath(path string) error {
	// The version starts at the last "@" of the last path segment. The
	// specification says "split once from right on '@'". Looking only at the
	// last segment keeps the "@" of an npm scope ("@babel/core") out of it.
	// A name may hold an unencoded "@" itself ("node@20@20.10.0" in brew).
	if at := strings.LastIndexByte(path, '@'); at > strings.LastIndexByte(path, '/') {
		// An "@" with nothing after it gives an empty version. That is the
		// same as no version.
		var err error
		if c.version, err = decodePurlComponent(path[at+1:], "version"); err != nil {
			return err
		}
		path = path[:at]
	}

	// A segment that is "." or ".." is kept as it is. The specification
	// forbids these two only in the subpath (clause 5.6.7). A PURL is not a
	// file path: no code may resolve these segments.
	var segments []string
	for _, raw := range splitSegments(path) {
		decoded, err := decodePurlComponent(raw, "path")
		if err != nil {
			return err
		}
		segments = append(segments, decoded)
	}
	if len(segments) == 0 {
		return fmt.Errorf("invalid purl: a name is required")
	}

	// The name is the last segment. A multi-segment name is everything
	// after the first segment, which is the namespace.
	nameStart := len(segments) - 1
	if hasMultiSegmentName(c.typ) && len(segments) > 2 {
		nameStart = 1
	}
	c.namespace, c.name = segments[:nameStart], segments[nameStart:]
	// A namespace segment holds no "/" (clause 5.6.3).
	for _, seg := range c.namespace {
		if err := rejectDecodedSlash(seg, "namespace"); err != nil {
			return err
		}
	}
	return nil
}

// hasMultiSegmentName reports whether the name of a type may have more than
// one segment. git is the only such type: its namespace is the host, and its
// name is the whole repository path on that host
// ("pkg:git/codeberg.org/forgejo/forgejo").
func hasMultiSegmentName(typ string) bool {
	return typ == "git"
}

// rejectDecodedSlash refuses a segment that holds a "/" after decoding. That
// "/" would add a segment that the split on "/" did not see. "How to parse a
// PURL" says to report an error. what names the component in the error.
func rejectDecodedSlash(seg, what string) error {
	if strings.Contains(seg, "/") {
		return fmt.Errorf("invalid purl %s segment %q", what, seg)
	}
	return nil
}

// parseQualifiers parses "key=value&key=value" (clause 5.6.6).
func parseQualifiers(raw string) (map[string]string, error) {
	out := map[string]string{}
	if raw == "" {
		return out, nil
	}
	for _, pair := range strings.Split(raw, "&") {
		if pair == "" {
			continue
		}
		// Split once from the left. The value may hold "=" itself.
		rawKey, rawValue, found := strings.Cut(pair, "=")
		key := strings.ToLower(rawKey)
		if !found || !qualifierKeyRe.MatchString(key) {
			return nil, fmt.Errorf("invalid purl qualifier %q", pair)
		}
		value, err := decodePurlComponent(rawValue, "qualifier")
		if err != nil {
			return nil, err
		}
		if _, exists := out[key]; exists {
			return nil, fmt.Errorf("duplicate purl qualifier %q", key)
		}
		// A pair with an empty value is the same as no pair at all.
		if value != "" {
			out[key] = value
		}
	}
	return out, nil
}

// parseSubpath parses "seg/seg" (clause 5.6.7).
func parseSubpath(raw string) ([]string, error) {
	var out []string
	for _, rawSeg := range splitSegments(raw) {
		seg, err := decodePurlComponent(rawSeg, "subpath")
		if err != nil {
			return nil, err
		}
		// A subpath segment shall not be "." or ".." (clause 5.6.7). "How to
		// parse a PURL" says what a parser does with one: discard it, like
		// an empty segment. The canonical subpath then has none. This also
		// covers the encoded form "%2e%2e", because the segment is decoded
		// first.
		if isDotSegment(seg) {
			continue
		}
		if err := rejectDecodedSlash(seg, "subpath"); err != nil {
			return nil, err
		}
		out = append(out, seg)
	}
	return out, nil
}

// isDotSegment reports whether seg is "." or "..". Only the subpath treats
// these two specially.
func isDotSegment(seg string) bool {
	return seg == "." || seg == ".."
}

// encode writes the decoded components in canonical, percent-encoded form.
func (c *purlComponents) encode() *ParsedPurl {
	p := &ParsedPurl{
		Type:       c.typ,
		Namespace:  encodeSegments(c.namespace),
		Name:       encodeSegments(c.name),
		Version:    purlEncode(c.version),
		Qualifiers: make(map[string]string, len(c.qualifiers)),
		Subpath:    encodeSegments(c.subpath),
	}
	for k, v := range c.qualifiers {
		p.Qualifiers[k] = purlEncode(v)
	}
	return p
}

// encodeSegments percent-encodes each segment and joins them with "/".
func encodeSegments(segments []string) string {
	out := make([]string, len(segments))
	for i, seg := range segments {
		out[i] = purlEncode(seg)
	}
	return strings.Join(out, "/")
}
