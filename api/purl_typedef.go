// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package api

// This file holds the Go shape of a Package URL type definition (#96).
//
// A type definition is one file in package-url/purl-spec:
// types/<type>-definition.json. The structs below mirror that file field by
// field, with the same nesting. Nothing is flattened or dropped.
//
// The values are not written by hand. internal/tools/purlgen reads the
// definition files and writes them as Go code into purl_types_gen.go. It
// decodes the JSON strictly into these structs: if upstream adds a field
// that has no place here, the generator fails instead of losing the field.
// Run ./scripts/gen-purl-types.sh to regenerate.

// PurlRequirement says whether a component is needed, allowed, or forbidden.
type PurlRequirement string

const (
	PurlRequired   PurlRequirement = "required"
	PurlOptional   PurlRequirement = "optional"
	PurlProhibited PurlRequirement = "prohibited"
	// PurlRequirementUnset means the definition does not say. The
	// specification treats that as optional.
	PurlRequirementUnset PurlRequirement = ""
)

// PurlTypeDefinition is one registered Package URL type.
type PurlTypeDefinition struct {
	// Schema and ID are the "$schema" and "$id" of the definition file.
	Schema string `json:"$schema"`
	ID     string `json:"$id"`
	// Type is the PURL type, such as "maven". TypeName is its display name.
	Type        string `json:"type"`
	TypeName    string `json:"type_name"`
	Description string `json:"description"`
	// Repository describes the default package registry of the type.
	Repository PurlRepositoryDefinition `json:"repository"`
	// Namespace, Name, Version, and Subpath hold the rules of one component
	// each. A nil pointer means the file has no such object.
	Namespace *PurlComponentDefinition `json:"namespace_definition,omitempty"`
	Name      *PurlComponentDefinition `json:"name_definition,omitempty"`
	Version   *PurlComponentDefinition `json:"version_definition,omitempty"`
	Subpath   *PurlComponentDefinition `json:"subpath_definition,omitempty"`
	// Qualifiers lists the qualifier keys the type defines.
	Qualifiers []PurlQualifierDefinition `json:"qualifiers_definition,omitempty"`
	Examples   []string                  `json:"examples,omitempty"`
	Note       string                    `json:"note,omitempty"`
	// ReferenceURLs point at documents about the package ecosystem.
	ReferenceURLs []string `json:"reference_urls,omitempty"`
}

// PurlRepositoryDefinition is the "repository" object of a type definition.
type PurlRepositoryDefinition struct {
	// UseRepository reports whether packages of the type come from a
	// registry at all.
	UseRepository bool `json:"use_repository"`
	// DefaultRepositoryURL is the public registry that is meant when a PURL
	// has no repository_url qualifier. It may be empty.
	DefaultRepositoryURL string `json:"default_repository_url,omitempty"`
	Note                 string `json:"note,omitempty"`
}

// PurlComponentDefinition holds the rules of one PURL component (namespace,
// name, version, or subpath).
type PurlComponentDefinition struct {
	Requirement PurlRequirement `json:"requirement,omitempty"`
	// CaseSensitive has three states. nil: the definition does not say, and
	// the case is kept. false: "the valid form is lowercase". true: the case
	// is kept.
	CaseSensitive *bool `json:"case_sensitive,omitempty"`
	// NativeName is what the ecosystem itself calls the component, such as
	// "groupId" for the maven namespace.
	NativeName string `json:"native_name,omitempty"`
	// PermittedCharacters is a regular expression the component must match.
	PermittedCharacters string `json:"permitted_characters,omitempty"`
	// NormalizationRules are rules in plain English. Code cannot run them.
	// The ones SCINTX implements are in purl_type_rules.go.
	NormalizationRules []string `json:"normalization_rules,omitempty"`
	Note               string   `json:"note,omitempty"`
}

// PurlQualifierDefinition is one entry of "qualifiers_definition".
type PurlQualifierDefinition struct {
	Key          string          `json:"key"`
	Requirement  PurlRequirement `json:"requirement,omitempty"`
	Description  string          `json:"description,omitempty"`
	DefaultValue string          `json:"default_value,omitempty"`
	NativeName   string          `json:"native_name,omitempty"`
}

// lowercase reports whether the component must be lowercased: the
// definition exists and says case_sensitive is false.
func (c *PurlComponentDefinition) lowercase() bool {
	return c != nil && c.CaseSensitive != nil && !*c.CaseSensitive
}

// PurlTypeDefinitionFor returns the definition of a registered type.
func PurlTypeDefinitionFor(typ string) (PurlTypeDefinition, bool) {
	def, ok := purlTypeDefinitions[typ]
	return def, ok
}

// IsRegisteredPurlType reports whether typ is a registered Package URL type.
func IsRegisteredPurlType(typ string) bool {
	_, ok := purlTypeDefinitions[typ]
	return ok
}

// boolPtr lets the generated code write a *bool as a short expression.
func boolPtr(b bool) *bool { return &b }
