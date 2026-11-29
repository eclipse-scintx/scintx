// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package api

// This file holds the rules of every registered Package URL type (#96).
//
// The table is a copy of the machine-readable fields in
// package-url/purl-spec (types/<type>-definition.json):
//
//   - namespace_definition.requirement -> ns
//   - <component>_definition.case_sensitive == false -> lower<Component>.
//     The spec says: "If false, the valid form is lowercase."
//   - qualifiers_definition[].requirement == "required" -> requiredQualifier
//
// A component with no case_sensitive field keeps its case.
//
// Rules that the definitions only give as text (for example the pypi name
// rule) cannot be put in a table. They are code in purl_type_rules.go.
//
// A type that is not in this table is not registered. The spec says such a
// PURL is still valid when it follows the general rules, so it gets the
// zero rule: namespace optional, case kept.
//
// To update: compare this table with the definitions at
// https://github.com/package-url/purl-spec/tree/main/types and re-run the
// official vectors (TestPurlSpecOfficialVectors).

// nsRequirement says whether a type needs, allows, or forbids a namespace.
type nsRequirement int

const (
	nsOptional nsRequirement = iota
	nsRequired
	nsProhibited
)

// purlTypeRule is the table row of one registered type.
type purlTypeRule struct {
	ns                nsRequirement
	lowerNS           bool
	lowerName         bool
	lowerVersion      bool
	requiredQualifier string
}

// purlTypeRules was checked against purl-spec commit 224e05d (2026-11-25).
//
// Two entries used to be different here, and two were added:
//   - npm no longer lowercases. The definition marks scope and name as case
//     sensitive, because old npm packages have mixed-case names.
//   - vscode-extension now lowercases publisher, name, and version. The
//     definition marks all three as not case sensitive.
//   - golang keeps its case. The definition marks namespace and name as case
//     sensitive (its free-text note still says "shall be lowercased"; the
//     machine-readable field is the one tools are told to apply).
var purlTypeRules = map[string]purlTypeRule{
	"alpm":             {ns: nsRequired, lowerNS: true, lowerName: true},
	"apk":              {ns: nsRequired, lowerNS: true, lowerName: true},
	"bazel":            {ns: nsProhibited},
	"bitbucket":        {ns: nsRequired, lowerNS: true, lowerName: true},
	"bitnami":          {ns: nsProhibited, lowerName: true},
	"brew":             {lowerNS: true, lowerName: true},
	"cargo":            {ns: nsProhibited},
	"chrome-extension": {ns: nsProhibited, lowerName: true},
	"cocoapods":        {ns: nsProhibited},
	"composer":         {ns: nsRequired, lowerNS: true, lowerName: true},
	"conan":            {},
	"conda":            {ns: nsProhibited},
	"cpan":             {},
	"cran":             {ns: nsProhibited},
	"deb":              {ns: nsRequired, lowerNS: true, lowerName: true},
	"docker":           {},
	"gem":              {ns: nsProhibited},
	"generic":          {},
	"git":              {ns: nsRequired},
	"github":           {ns: nsRequired, lowerNS: true, lowerName: true},
	"golang":           {ns: nsRequired},
	"hackage":          {ns: nsProhibited},
	"hex":              {lowerNS: true, lowerName: true},
	"huggingface":      {ns: nsRequired, lowerVersion: true},
	"julia":            {ns: nsProhibited, requiredQualifier: "uuid"},
	"luarocks":         {lowerNS: true, lowerName: true},
	"maven":            {ns: nsRequired},
	"mlflow":           {ns: nsProhibited},
	"npm":              {},
	"nuget":            {ns: nsProhibited},
	"oci":              {ns: nsProhibited, lowerName: true, lowerVersion: true},
	"opam":             {ns: nsProhibited},
	"otp":              {ns: nsProhibited, lowerName: true},
	"pub":              {ns: nsProhibited, lowerName: true},
	"pypi":             {ns: nsProhibited, lowerName: true, lowerVersion: true},
	"qpkg":             {ns: nsRequired, lowerNS: true},
	"rpm":              {ns: nsRequired, lowerNS: true},
	"swid":             {requiredQualifier: "tag_id"},
	"swift":            {ns: nsRequired},
	"vcpkg":            {ns: nsProhibited},
	"vscode-extension": {ns: nsRequired, lowerNS: true, lowerName: true, lowerVersion: true},
	"yocto":            {lowerNS: true},
}

// IsRegisteredPurlType reports whether typ is a registered Package URL type.
func IsRegisteredPurlType(typ string) bool {
	_, ok := purlTypeRules[typ]
	return ok
}
