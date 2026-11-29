// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package api

import (
	"fmt"
	"net/url"
	"strings"
	"unicode/utf8"
)

// purlEncode percent-encodes one component for the canonical form
// (clause 5.4 of the specification). Hex digits are upper case.
//
// Kept as is: ASCII letters, digits, "-", ".", "_", "~", and ":".
// The specification says the colon "shall not be percent-encoded", so a
// Debian epoch stays "1:2.4" and a digest stays "sha256:ab12". This function
// used to write "%3A". That was a deviation and is fixed.
//
// Slash is not left raw: callers encode one path segment at a time and join
// the segments with "/" themselves.
func purlEncode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isPurlUnreserved(c) || c == ':' {
			b.WriteByte(c)
			continue
		}
		fmt.Fprintf(&b, "%%%02X", c)
	}
	return b.String()
}

func isPurlUnreserved(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
		c == '-' || c == '.' || c == '_' || c == '~'
}

// hasControlOrSpace reports a raw space or an ASCII control character.
func hasControlOrSpace(s string) bool {
	return strings.ContainsRune(s, ' ') || hasControl(s)
}

// hasControl reports an ASCII control character (below 0x20, or 0x7f).
func hasControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// decodePurlComponent percent-decodes one purl component. Invalid escapes
// fail closed.
//
// A decoded space is allowed. The specification says a space is written as
// "%20", and real versions use it ("1.0.0%20Final"). This function used to
// refuse it. That was a deviation and is fixed.
//
// A decoded control character (tab, newline, NUL, ...) is allowed too. The
// specification says a component "may contain any Unicode character", and
// its grammar lists %00 to %1F. (This function used to refuse them, to keep
// line breaks out of logs and reports. That was stricter than the
// specification.) The decoded text is safe to carry: the canonical PURL
// writes the character percent-encoded again, JSON output escapes it, and
// the log handler quotes it.
//
// The decoded bytes must be valid UTF-8 (clause 5.4). Bytes that are not,
// such as "%FF", are no Unicode character and fail closed.
func decodePurlComponent(raw, what string) (string, error) {
	if raw == "" {
		return "", nil
	}
	decoded, err := url.PathUnescape(raw)
	if err != nil {
		return "", fmt.Errorf("invalid purl %s encoding: %w", what, err)
	}
	if !utf8.ValidString(decoded) {
		return "", fmt.Errorf("invalid purl %s: the percent-encoded bytes are not valid UTF-8", what)
	}
	return decoded, nil
}

// PurlType returns the lowercase ecosystem type of a Package URL.
func PurlType(purl string) (string, error) {
	p, err := ParsePurl(purl)
	if err != nil {
		return "", err
	}
	return p.Type, nil
}

// PurlVersion returns the version component of a Package URL and whether it is present.
func PurlVersion(purl string) (string, bool, error) {
	p, err := ParsePurl(purl)
	if err != nil {
		return "", false, err
	}
	return p.Version, p.Version != "", nil
}

// decodeSegments percent-decodes a canonical "/"-joined component. Each
// segment is decoded on its own and they are joined with "/" again.
func decodeSegments(canonical string) string {
	val, _ := url.PathUnescape(canonical)
	return val
}

// DecodedNamespace returns the percent-decoded namespace segment(s) of p.
func (p *ParsedPurl) DecodedNamespace() string { return decodeSegments(p.Namespace) }

// DecodedName returns the percent-decoded package name of p.
func (p *ParsedPurl) DecodedName() string { return decodeSegments(p.Name) }

// DecodedVersion returns the percent-decoded package version of p.
func (p *ParsedPurl) DecodedVersion() string { return decodeSegments(p.Version) }

// DecodedSubpath returns the percent-decoded subpath of p.
func (p *ParsedPurl) DecodedSubpath() string { return decodeSegments(p.Subpath) }

// DecodedQualifier returns the percent-decoded value for qualifier key.
func (p *ParsedPurl) DecodedQualifier(key string) string {
	raw, ok := p.Qualifiers[strings.ToLower(key)]
	if !ok {
		return ""
	}
	val, err := url.PathUnescape(raw)
	if err != nil {
		return raw
	}
	return strings.TrimSpace(val)
}
