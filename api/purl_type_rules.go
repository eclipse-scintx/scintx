// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package api

import (
	"fmt"
	"regexp"
	"strings"
)

// This file applies the rules of the registered types to a parsed PURL.
// The table rules come from purl_types.go. The rules that the type
// definitions only give as text are the small functions at the end.

var (
	// pypiSepRunRe matches a run of "-", "_", or ".". The pypi definition
	// says to replace each run with one "-". The old pattern left "." alone.
	pypiSepRunRe = regexp.MustCompile(`[-_.]+`)
	// pubInvalidRe matches every character a pub name may not hold.
	pubInvalidRe = regexp.MustCompile(`[^a-z0-9_]`)
	// The two chrome-extension patterns are "permitted_characters" in the
	// type definition.
	chromeNameRe    = regexp.MustCompile(`^[a-p]{32}$`)
	chromeVersionRe = regexp.MustCompile(`^\d+(\.\d+){0,3}$`)
)

// applyTypeRules checks and normalizes c by the rules of its type.
func applyTypeRules(c *purlComponents) error {
	// A type that is not registered gets the zero rule.
	rule := purlTypeRules[c.typ]

	switch {
	case rule.ns == nsRequired && len(c.namespace) == 0:
		return fmt.Errorf("invalid purl: type %q requires a namespace", c.typ)
	case rule.ns == nsProhibited && len(c.namespace) > 0:
		return fmt.Errorf("invalid purl: type %q does not allow a namespace", c.typ)
	}
	if q := rule.requiredQualifier; q != "" && c.qualifiers[q] == "" {
		return fmt.Errorf("invalid purl: type %q requires the %q qualifier", c.typ, q)
	}

	if rule.lowerNS {
		lowerAll(c.namespace)
	}
	if rule.lowerName {
		lowerAll(c.name)
	}
	if rule.lowerVersion {
		c.version = strings.ToLower(c.version)
	}
	return applyTextRules(c)
}

// lowerAll lowercases every segment in place.
func lowerAll(segments []string) {
	for i, seg := range segments {
		segments[i] = strings.ToLower(seg)
	}
}

// applyTextRules holds the rules a type definition gives only as text
// ("normalization_rules", "permitted_characters", or a note that says
// "shall").
func applyTextRules(c *purlComponents) error {
	name := c.name[len(c.name)-1]
	switch c.typ {
	case "pypi":
		// "Replace runs of consecutive dash, underscore, or dot characters
		// with a single dash." Lowercasing was done by the table.
		name = pypiSepRunRe.ReplaceAllString(name, "-")
	case "pub":
		// "Replace non-[a-z] letters, non-[0-9] digits with underscore."
		name = pubInvalidRe.ReplaceAllString(name, "_")
	case "mlflow":
		// The name case depends on the server. Databricks is not case
		// sensitive and "shall be lowercased". Azure ML keeps its case.
		if strings.Contains(strings.ToLower(c.qualifiers["repository_url"]), "databricks") {
			name = strings.ToLower(name)
		}
	case "cpan":
		// "A distribution name shall not contain the string '::'". That
		// form is a module name, not a distribution name.
		if strings.Contains(name, "::") {
			return fmt.Errorf("invalid purl: cpan name %q is a module name, not a distribution name", name)
		}
	case "swift":
		// "The namespace is source host and user/organization": two parts,
		// as in "github.com/Alamofire". With only the host, the owner or
		// the name is missing ("pkg:swift/github.com/Alamofire/@5.4.3").
		if len(c.namespace) < 2 {
			return fmt.Errorf("invalid purl: swift namespace must be the source host and the user or organization")
		}
	case "chrome-extension":
		if !chromeNameRe.MatchString(name) {
			return fmt.Errorf("invalid purl: chrome-extension name %q must be 32 letters a-p", name)
		}
		if c.version != "" && !chromeVersionRe.MatchString(c.version) {
			return fmt.Errorf("invalid purl: chrome-extension version %q must be 1 to 4 numbers", c.version)
		}
	}
	c.name[len(c.name)-1] = name
	return nil
}
