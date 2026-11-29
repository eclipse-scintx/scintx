// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package api

import (
	"fmt"
	"regexp"
)

// This file turns the Package URL type definitions into the rules the parser
// applies (#96).
//
// The definitions are generated from package-url/purl-spec into
// purl_types_gen.go (see purl_typedef.go). This file used to hold a table
// that was copied from them by hand, with only four fields per type. That
// table is gone: the rules are now read from the full definitions when the
// program starts. A change upstream reaches the parser by regenerating, with
// no hand editing.
//
// What is read from a definition:
//
//   - namespace_definition.requirement -> ns
//   - <component>_definition.case_sensitive == false -> lower<Component>.
//     The spec says: "If false, the valid form is lowercase."
//   - <component>_definition.permitted_characters -> a pattern to match
//   - qualifiers_definition[].requirement == "required" -> requiredQualifiers
//
// A component with no case_sensitive field keeps its case.
//
// Rules that the definitions only give as text (for example the pypi name
// rule) cannot be read by code. They are in purl_type_rules.go.
//
// A type that is not registered has no definition. The spec says such a
// PURL is still valid when it follows the general rules, so it gets the
// zero rule: namespace optional, case kept.

// purlTypeRule holds the machine-readable rules of one registered type.
type purlTypeRule struct {
	ns           PurlRequirement
	lowerNS      bool
	lowerName    bool
	lowerVersion bool
	// namePattern and versionPattern come from "permitted_characters".
	// They are nil when the definition has none.
	namePattern    *regexp.Regexp
	versionPattern *regexp.Regexp
	// requiredQualifiers lists the qualifier keys a PURL of the type must
	// carry (for example "uuid" for julia).
	requiredQualifiers []string
}

// purlTypeRules holds the rule of every registered type. It is built once
// from the generated definitions.
//
// Notes on three types, all of which follow from the definitions:
//   - npm keeps its case. The definition marks scope and name as case
//     sensitive, because old npm packages have mixed-case names.
//   - vscode-extension lowercases publisher, name, and version. The
//     definition marks all three as not case sensitive.
//   - golang keeps its case. The definition marks namespace and name as case
//     sensitive (its free-text note still says "shall be lowercased"; the
//     machine-readable field is the one tools are told to apply).
var purlTypeRules = mustBuildPurlTypeRules(purlTypeDefinitions)

// mustBuildPurlTypeRules derives the rules from the definitions. It panics
// on a pattern that does not compile. The definitions are generated code, so
// that can only happen right after regenerating, and the tests catch it.
func mustBuildPurlTypeRules(defs map[string]PurlTypeDefinition) map[string]purlTypeRule {
	rules := make(map[string]purlTypeRule, len(defs))
	for typ, def := range defs {
		rule := purlTypeRule{
			lowerNS:        def.Namespace.lowercase(),
			lowerName:      def.Name.lowercase(),
			lowerVersion:   def.Version.lowercase(),
			namePattern:    mustPattern(typ, def.Name),
			versionPattern: mustPattern(typ, def.Version),
		}
		if def.Namespace != nil {
			rule.ns = def.Namespace.Requirement
		}
		for _, q := range def.Qualifiers {
			if q.Requirement == PurlRequired {
				rule.requiredQualifiers = append(rule.requiredQualifiers, q.Key)
			}
		}
		rules[typ] = rule
	}
	return rules
}

// mustPattern compiles the permitted_characters pattern of a component.
// It returns nil when the component has none.
func mustPattern(typ string, c *PurlComponentDefinition) *regexp.Regexp {
	if c == nil || c.PermittedCharacters == "" {
		return nil
	}
	re, err := regexp.Compile(c.PermittedCharacters)
	if err != nil {
		panic(fmt.Sprintf("purl type %q: bad permitted_characters pattern %q: %v", typ, c.PermittedCharacters, err))
	}
	return re
}
