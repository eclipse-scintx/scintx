// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package api

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// PurlComponents are the plain (not percent-encoded) parts of a Package URL.
// BuildPurl turns them into a canonical PURL.
type PurlComponents struct {
	Type       string
	Namespace  string
	Name       string
	Version    string
	Qualifiers map[string]string
	Subpath    string
}

// BuildPurl builds a canonical Package URL from plain components. It follows
// "How to build a PURL" in the specification and applies the same type rules
// as ParsePurl, so both give the same canonical form.
//
// The gateway itself only parses. BuildPurl exists so that the "build" half
// of the official test vectors runs against the same rules, and so code that
// has components (not a string) does not glue a PURL together by hand.
func BuildPurl(in PurlComponents) (*ParsedPurl, error) {
	if !purlTypeRe.MatchString(in.Type) {
		return nil, fmt.Errorf("invalid purl type: %q", in.Type)
	}
	// The components are plain text and may hold any Unicode character, also
	// a control character (clause 5.6). It is percent-encoded in the output.
	// Text that is not valid UTF-8 cannot be encoded (clause 5.4).
	for _, v := range []string{in.Namespace, in.Name, in.Version, in.Subpath} {
		if !utf8.ValidString(v) {
			return nil, fmt.Errorf("invalid purl: a component is not valid UTF-8")
		}
	}
	c := &purlComponents{
		typ:        strings.ToLower(in.Type),
		namespace:  splitSegments(in.Namespace),
		version:    in.Version,
		qualifiers: map[string]string{},
		subpath:    splitSegments(in.Subpath),
	}
	// The name is one segment, even when it holds a "/". The "/" is then
	// percent-encoded. A multi-segment name is split instead.
	name := strings.Trim(in.Name, "/")
	if name == "" {
		return nil, fmt.Errorf("invalid purl: a name is required")
	}
	c.name = []string{name}
	if hasMultiSegmentName(c.typ) {
		c.name = splitSegments(name)
	}
	for rawKey, value := range in.Qualifiers {
		key := strings.ToLower(rawKey)
		if !qualifierKeyRe.MatchString(key) {
			return nil, fmt.Errorf("invalid purl qualifier key %q", rawKey)
		}
		if _, exists := c.qualifiers[key]; exists {
			return nil, fmt.Errorf("duplicate purl qualifier %q", key)
		}
		if !utf8.ValidString(value) {
			return nil, fmt.Errorf("invalid purl qualifier %q: the value is not valid UTF-8", key)
		}
		// An empty value is the same as no qualifier.
		if value != "" {
			c.qualifiers[key] = value
		}
	}
	// "." and ".." subpath segments are discarded, as in parsing ("How to
	// build a PURL"). In the namespace and name they are kept: the
	// specification forbids them only in the subpath.
	c.subpath = dropDotSegments(c.subpath)
	submittedNS, submittedName := strings.Join(c.namespace, "/"), strings.Join(c.name, "/")
	if err := applyTypeRules(c); err != nil {
		return nil, err
	}
	p := c.encode()
	p.SubmittedNamespace, p.SubmittedName = submittedNS, submittedName
	return p, nil
}

// dropDotSegments returns segments without the "." and ".." entries.
func dropDotSegments(segments []string) []string {
	var out []string
	for _, seg := range segments {
		if !isDotSegment(seg) {
			out = append(out, seg)
		}
	}
	return out
}

// splitSegments splits on "/" and drops empty segments. Leading, trailing,
// and doubled slashes are not significant in a PURL.
func splitSegments(s string) []string {
	var out []string
	for _, seg := range strings.Split(s, "/") {
		if seg != "" {
			out = append(out, seg)
		}
	}
	return out
}
