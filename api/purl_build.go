// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package api

import (
	"fmt"
	"strings"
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
	for _, v := range []string{in.Namespace, in.Name, in.Version, in.Subpath} {
		if hasControl(v) {
			return nil, fmt.Errorf("invalid purl: contains control characters")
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
	// percent-encoded. git is the exception, as in parsePath.
	name := strings.Trim(in.Name, "/")
	if name == "" {
		return nil, fmt.Errorf("invalid purl: a name is required")
	}
	c.name = []string{name}
	if c.typ == "git" {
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
		if hasControl(value) {
			return nil, fmt.Errorf("invalid purl qualifier %q: contains control characters", key)
		}
		// An empty value is the same as no qualifier.
		if value != "" {
			c.qualifiers[key] = value
		}
	}
	// "." and ".." are refused in every path-like component, as in parsing.
	for _, segments := range [][]string{c.namespace, c.name, c.subpath} {
		for _, seg := range segments {
			if err := checkPathSegment(seg); err != nil {
				return nil, err
			}
		}
	}
	submittedNS, submittedName := strings.Join(c.namespace, "/"), strings.Join(c.name, "/")
	if err := applyTypeRules(c); err != nil {
		return nil, err
	}
	p := c.encode()
	p.SubmittedNamespace, p.SubmittedName = submittedNS, submittedName
	return p, nil
}

// splitSegments splits on "/" and drops empty segments.
func splitSegments(s string) []string {
	var out []string
	for _, seg := range strings.Split(s, "/") {
		if seg != "" {
			out = append(out, seg)
		}
	}
	return out
}
