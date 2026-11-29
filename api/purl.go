// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0
package api

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// This file parses a Package URL (PURL) as the specification defines it:
// ECMA-427 clause 5 (package-url/purl-spec, docs/specification/standard) and
// the registered type definitions (see purl_types.go).
//
// The parser used to differ from the specification on purpose in three
// places (golang, vscode-extension, pypi), and by accident in several more
// (":" was percent-encoded, a subpath with a leading "/" was refused, an
// encoded space was refused, type rules were missing). All of that is gone.
// The canonical form is now exactly the one the specification gives.
// TestPurlSpecOfficialVectors runs the official test vectors to prove it.
//
// A provider that needs something else, such as the exact letter case a
// client typed, gets it in its own conformance layer (adapter/<provider>/
// conformance.go). See SubmittedNamespace below.

// There is no length limit on a Package URL. The specification sets none, so
// the parser sets none either. (A MaxPurlLength of 2048 bytes used to be
// enforced here. It refused PURLs that the specification allows.) What
// bounds the input is the size limit of the HTTP request, in
// internal/server. That is a limit of the transport, and it answers as one.

var (
	// purlTypeRe is the type rule of clause 5.6.2: ASCII letters, digits,
	// "." and "-", starting with a letter. "+" used to be allowed here. The
	// specification does not allow it.
	purlTypeRe = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9.-]*$`)
	// qualifierKeyRe is the key rule of clause 5.6.6. It is matched after the
	// key was lowercased.
	qualifierKeyRe = regexp.MustCompile(`^[a-z][a-z0-9._-]*$`)
)

// ParsedPurl holds the validated, canonicalized components of a Package URL
// per the canonical PURL specification so adapters can inspect components
// without re-parsing raw PURL strings (#96).
//
// Type, Namespace, Name, Version, Qualifiers, and Subpath are in canonical
// form: normalized by the type rules and percent-encoded. Use the Decoded*
// methods (purl_norm.go) to read them as plain text.
type ParsedPurl struct {
	Type       string
	Namespace  string
	Name       string
	Version    string
	Qualifiers map[string]string
	Subpath    string

	// SubmittedNamespace and SubmittedName are the namespace and name as
	// they were written in the parsed string: percent-decoded, but before
	// any type rule changed them (for example before lowercasing).
	//
	// They are not part of the canonical PURL. They exist for one reason: a
	// type such as vscode-extension is not case sensitive, so its canonical
	// form is lowercase, but a provider may still compare names case
	// sensitively. That provider's conformance layer can then try the
	// spelling the client sent. Shared code must not use these fields.
	SubmittedNamespace string
	SubmittedName      string
}

// ParsePurl validates and normalizes a Package URL string into its canonical
// components (#96). The steps follow "How to parse a PURL" in the
// specification, from right (subpath) to left (scheme).
func ParsePurl(purl string) (*ParsedPurl, error) {
	if purl == "" {
		return nil, fmt.Errorf("invalid purl: it is empty")
	}
	// A raw space or control character is never valid. A PURL string is
	// made of the permitted ASCII characters only (clause 5.2). A space
	// inside a component must be written as %20 (clause 5.4), and a control
	// character as its percent-encoded form (for example %0A).
	if hasControlOrSpace(purl) {
		return nil, fmt.Errorf("invalid purl: contains whitespace or control characters")
	}

	rest, rawSubpath := cutLast(purl, '#')
	rest, rawQualifiers := cutLast(rest, '?')

	// Scheme: the constant "pkg", followed by ":". Any "/" after the colon
	// is not significant (clause 5.6.1).
	colon := strings.IndexByte(rest, ':')
	if colon < 0 || !strings.EqualFold(rest[:colon], "pkg") {
		return nil, fmt.Errorf("invalid purl: the scheme must be \"pkg:\" in %s", purl)
	}
	rest = strings.TrimLeft(rest[colon+1:], "/")

	rawType, path, found := strings.Cut(rest, "/")
	if !purlTypeRe.MatchString(rawType) {
		return nil, fmt.Errorf("invalid purl type: %q", rawType)
	}
	if !found {
		return nil, fmt.Errorf("invalid purl: a name is required in %s", purl)
	}

	c := &purlComponents{typ: strings.ToLower(rawType)}
	var err error
	if err = c.parsePath(path); err != nil {
		return nil, fmt.Errorf("%w in %s", err, purl)
	}
	if c.qualifiers, err = parseQualifiers(rawQualifiers); err != nil {
		return nil, err
	}
	if c.subpath, err = parseSubpath(rawSubpath); err != nil {
		return nil, err
	}
	submittedNS, submittedName := strings.Join(c.namespace, "/"), strings.Join(c.name, "/")
	if err = applyTypeRules(c); err != nil {
		return nil, fmt.Errorf("%w in %s", err, purl)
	}

	p := c.encode()
	p.SubmittedNamespace, p.SubmittedName = submittedNS, submittedName
	return p, nil
}

// cutLast splits s at the last sep. Without sep it returns s and "".
func cutLast(s string, sep byte) (before, after string) {
	if i := strings.LastIndexByte(s, sep); i >= 0 {
		return s[:i], s[i+1:]
	}
	return s, ""
}

// CanonicalPurl validates and normalizes a Package URL string.
func CanonicalPurl(purl string) (string, error) {
	p, err := ParsePurl(purl)
	if err != nil {
		return "", err
	}
	return p.String(), nil
}

// BaseCoordinate returns "pkg:<type>[/<namespace>]/<name>[@<version>]" without
// qualifiers or subpath.
func (p *ParsedPurl) BaseCoordinate() string {
	var b strings.Builder
	fmt.Fprintf(&b, "pkg:%s", p.Type)
	if p.Namespace != "" {
		fmt.Fprintf(&b, "/%s", p.Namespace)
	}
	fmt.Fprintf(&b, "/%s", p.Name)
	if p.Version != "" {
		fmt.Fprintf(&b, "@%s", p.Version)
	}
	return b.String()
}

// String returns the full canonical Package URL string.
func (p *ParsedPurl) String() string {
	var b strings.Builder
	b.WriteString(p.BaseCoordinate())
	if len(p.Qualifiers) > 0 {
		keys := make([]string, 0, len(p.Qualifiers))
		for k := range p.Qualifiers {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		qs := make([]string, 0, len(keys))
		for _, k := range keys {
			qs = append(qs, fmt.Sprintf("%s=%s", k, p.Qualifiers[k]))
		}
		fmt.Fprintf(&b, "?%s", strings.Join(qs, "&"))
	}
	if p.Subpath != "" {
		fmt.Fprintf(&b, "#%s", p.Subpath)
	}
	return b.String()
}
