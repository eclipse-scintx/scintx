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

// MaxPurlLength caps the total byte length of a submitted Package URL.
const MaxPurlLength = 2048

// namespaceLowerTypes and nameLowerTypes list the ecosystems whose PURL
// specification mandates lowercasing the namespace and/or package name (#96).
// github is listed so pkg:github/Org/Repo and pkg:github/org/repo match.
//
// Three types deliberately differ from the PURL type definitions. They were
// checked against package-url/purl-spec (types/*-definition.json):
//
//   - golang: the spec text says to lowercase the namespace and name. We keep
//     the case. Go module paths are case sensitive, and lowercasing
//     "github.com/Masterminds/vcs" would name a different module.
//   - vscode-extension: the spec says the publisher and name are not case
//     sensitive. We keep the case. OSV matches these names case-sensitively
//     and stores some in mixed case, so lowercasing here would make those
//     advisories unreachable. See adapter/osv/conformance_vscode.go.
//   - pypi: the spec also folds "." and runs of "-", "_", "." into one "-".
//     We only replace "_" with "-", so "zope.interface" keeps its dot.
//
// Note: this changes the stored canonical form of golang, gem, and pypi PURLs
// compared with earlier releases, which lowercased golang and gem names.
var namespaceLowerTypes = map[string]bool{
	"apk": true, "bitbucket": true, "composer": true, "deb": true,
	"github": true, "hex": true, "npm": true, "pypi": true, "rpm": true,
}

var nameLowerTypes = map[string]bool{
	"apk": true, "bitbucket": true, "composer": true, "deb": true,
	"github": true, "hex": true, "npm": true, "pub": true, "pypi": true,
}

var (
	// Per package-url/purl-spec ("How to parse a purl string"), any leading '/'
	// characters immediately following the "pkg:" scheme are stripped (#96).
	purlRe         = regexp.MustCompile(`^pkg:/*([^/#?]+)((?:/[^?#]*)?)(([?#].*)?)$`)
	purlTypeRe     = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9.+-]*$`)
	qualifierKeyRe = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9._-]*$`)
	pypiSepRunRe   = regexp.MustCompile(`[-_]+`)
)

// ParsedPurl holds the validated, canonicalized components of a Package URL
// per the canonical PURL specification so adapters can inspect components
// without re-parsing raw PURL strings (#96).
type ParsedPurl struct {
	Type       string
	Namespace  string
	Name       string
	Version    string
	Qualifiers map[string]string
	Subpath    string
}

// ParsePurl validates and normalizes a Package URL string into its canonical
// components (#96).
func ParsePurl(purl string) (*ParsedPurl, error) {
	if len(purl) == 0 || len(purl) > MaxPurlLength {
		return nil, fmt.Errorf("invalid purl length: %d", len(purl))
	}
	if hasControlOrSpace(purl) {
		return nil, fmt.Errorf("invalid purl: contains whitespace or control characters")
	}

	m := purlRe.FindStringSubmatch(purl)
	if m == nil {
		return nil, fmt.Errorf("invalid purl: %s", purl)
	}
	rawType := m[1]
	if !purlTypeRe.MatchString(rawType) {
		return nil, fmt.Errorf("invalid purl type: %q", rawType)
	}
	typ := strings.ToLower(rawType)
	rest := m[2]
	tail := m[3]

	p := &ParsedPurl{Type: typ, Qualifiers: map[string]string{}}
	if len(rest) > 0 {
		body := rest[1:]
		if lastSlash := strings.LastIndex(body, "/"); lastSlash >= 0 {
			p.Namespace = body[:lastSlash]
			p.Name = body[lastSlash+1:]
		} else {
			p.Name = body
		}
	}

	if idx := strings.Index(p.Name, "@"); idx >= 0 {
		p.Version = p.Name[idx+1:]
		p.Name = p.Name[:idx]
		// An unencoded "@" inside the version is a second separator. The
		// encoded form %40 is fine and is decoded below.
		if p.Version == "" || strings.Contains(p.Version, "@") {
			return nil, fmt.Errorf("invalid purl version in %s", purl)
		}
	}
	// Decode, reject "." and ".." (including the encoded form %2e%2e), then
	// re-encode. The raw string checks above cannot see a segment that is
	// still percent-encoded.
	var err error
	if p.Namespace, err = normalizePurlPath(p.Namespace, "namespace", namespaceLowerTypes[typ]); err != nil {
		return nil, err
	}
	if p.Name, err = normalizePurlPath(p.Name, "name", nameLowerTypes[typ]); err != nil {
		return nil, err
	}
	if typ == "pypi" {
		// Per the PURL specification for pypi (PEP 503), runs of underscores
		// and dashes in PyPI package names collapse to a single dash (#96).
		p.Name = pypiSepRunRe.ReplaceAllString(p.Name, "-")
	}
	if p.Name == "" || strings.Contains(p.Name, "/") {
		return nil, fmt.Errorf("invalid purl package coordinates in %s", purl)
	}
	if p.Version, err = normalizePurlToken(p.Version, "version"); err != nil {
		return nil, err
	}

	if len(tail) > 0 && tail[0] == '?' {
		body := tail[1:]
		if idx := strings.Index(body, "#"); idx >= 0 {
			p.Subpath = body[idx+1:]
			body = body[:idx]
		}
		if body == "" {
			return nil, fmt.Errorf("invalid purl: empty qualifiers")
		}
		for _, kv := range strings.Split(body, "&") {
			eq := strings.Index(kv, "=")
			if eq <= 0 || eq == len(kv)-1 {
				return nil, fmt.Errorf("invalid purl qualifier %q", kv)
			}
			k := strings.ToLower(kv[:eq])
			v := kv[eq+1:]
			if !qualifierKeyRe.MatchString(k) || strings.Contains(v, "=") {
				return nil, fmt.Errorf("invalid purl qualifier %q", kv)
			}
			decoded, err := normalizePurlToken(v, "qualifier")
			if err != nil {
				return nil, err
			}
			if _, exists := p.Qualifiers[k]; exists {
				return nil, fmt.Errorf("duplicate purl qualifier %q", k)
			}
			p.Qualifiers[k] = decoded
		}
	} else if len(tail) > 0 && tail[0] == '#' {
		p.Subpath = tail[1:]
		if p.Subpath == "" {
			return nil, fmt.Errorf("invalid purl: empty subpath")
		}
	}

	if p.Subpath, err = normalizePurlPath(p.Subpath, "subpath", false); err != nil {
		return nil, err
	}
	return p, nil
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
