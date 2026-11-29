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
	// for every type except git (see parsePath).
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
	// The old code refused a second "@".
	if at := strings.LastIndexByte(path, '@'); at > strings.LastIndexByte(path, '/') {
		// An "@" with nothing after it gives an empty version. That is the
		// same as no version. The old code refused it.
		var err error
		if c.version, err = decodePurlComponent(path[at+1:], "version"); err != nil {
			return err
		}
		path = path[:at]
	}

	// Leading, trailing, and doubled slashes are not significant. Empty
	// segments are dropped.
	var segments []string
	for _, raw := range strings.Split(path, "/") {
		if raw == "" {
			continue
		}
		decoded, err := decodePurlComponent(raw, "path")
		if err != nil {
			return err
		}
		if err = checkPathSegment(decoded); err != nil {
			return err
		}
		segments = append(segments, decoded)
	}
	if len(segments) == 0 {
		return fmt.Errorf("invalid purl: a name is required")
	}

	// The name is the last segment. git is the one exception: its namespace
	// is the host, and its name is the whole repository path on that host
	// ("pkg:git/codeberg.org/forgejo/forgejo").
	nameStart := len(segments) - 1
	if c.typ == "git" && len(segments) > 2 {
		nameStart = 1
	}
	c.namespace, c.name = segments[:nameStart], segments[nameStart:]
	// A decoded "/" inside a namespace segment would add a segment that the
	// split above did not see (clause 5.6.3).
	for _, seg := range c.namespace {
		if strings.Contains(seg, "/") {
			return fmt.Errorf("invalid purl namespace segment %q", seg)
		}
	}
	return nil
}

// checkPathSegment refuses a namespace or name segment that is "." or "..".
//
// This is a gateway input limit, like MaxPurlLength. The specification
// forbids these two segments only in the subpath. No package has such a
// name, and adapters put the namespace and name into provider URL paths,
// where ".." would point at a different resource. This also blocks the
// encoded form "%2e%2e", because the check runs after decoding.
func checkPathSegment(seg string) error {
	if seg == "." || seg == ".." {
		return fmt.Errorf("invalid purl path segment %q", seg)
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
		// Split once from the left. The value may hold "=" itself. The old
		// code refused that.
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
		// A pair with an empty value is the same as no pair at all. The old
		// code refused it.
		if value != "" {
			out[key] = value
		}
	}
	return out, nil
}

// parseSubpath parses "seg/seg" (clause 5.6.7).
func parseSubpath(raw string) ([]string, error) {
	var out []string
	for _, rawSeg := range strings.Split(raw, "/") {
		// Leading, trailing, and doubled slashes are not significant. The
		// old code refused them.
		if rawSeg == "" {
			continue
		}
		seg, err := decodePurlComponent(rawSeg, "subpath")
		if err != nil {
			return nil, err
		}
		// A segment shall not be "." or "..", and shall not hold a "/".
		// This also blocks the encoded forms "%2e%2e" and "%2F".
		if seg == "." || seg == ".." || strings.Contains(seg, "/") {
			return nil, fmt.Errorf("invalid purl subpath segment %q", seg)
		}
		out = append(out, seg)
	}
	return out, nil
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
