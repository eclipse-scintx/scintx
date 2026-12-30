// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

// Package policy loads, validates, and evaluates SCINTX YAML policies (#68, #69, #72, #75).
package policy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/eclipse-scintx/scintx/api"
	"gopkg.in/yaml.v3"
)

// Policy wraps a validated PolicyDefinition.
type Policy struct {
	def api.PolicyDefinition
}

// Default returns the built-in baseline-security policy matching policies/baseline-security.yaml.
func Default() *Policy {
	return &Policy{
		def: api.PolicyDefinition{
			SchemaVersion: api.SchemaVersionV1,
			ID:            "baseline-security",
			Name:          "Baseline Security",
			Version:       "1.0.0",
			Description:   "Basic supply chain security checks",
			Capabilities: []api.Capability{
				api.CapabilityThreats,
				api.CapabilityVulnerabilities,
			},
			Violations: map[string]api.PolicyRule{
				"known-malware": {
					Description: "Artifact contains known malware",
					When:        `threats.checks["malware"].findings.size() > 0`,
				},
				"critical-vulnerability": {
					Description: "Artifact contains critical vulnerabilities",
					When:        `vulnerabilities.findings.any(f => f.severity == "critical")`,
				},
				"provider-run-incomplete": {
					Description: "A selected provider run did not complete successfully",
					When:        `aggregateReport.providerRuns.any(r => r.status != "completed")`,
				},
			},
			Annotations: map[string]api.PolicyRule{
				"needs-review": {
					Description: "Artifact has high-severity findings",
					When:        `vulnerabilities.findings.any(f => f.severity == "high")`,
				},
			},
			EvaluationDeadline: "10m",
			ParsedDeadline:     10 * time.Minute,
			Providers: api.PolicyProviders{
				Requested: []string{"osv"},
				Denylist:  []string{"acme"},
			},
		},
	}
}

// DefaultPoliciesDir is the default directory searched for *.yaml / *.yml policies.
const DefaultPoliciesDir = "policies"

// DefaultPolicyID is the built-in default policy identifier.
const DefaultPolicyID = "baseline-security"

// Catalog holds loaded policies keyed by ID along with the gateway's default policy ID (#65, #68, #73).
type Catalog struct {
	policies  map[string]*Policy
	defaultID string
}

// DefaultCatalog returns a catalog containing the built-in baseline-security policy.
func DefaultCatalog() *Catalog {
	def := Default()
	return &Catalog{
		policies:  map[string]*Policy{def.def.ID: def},
		defaultID: def.def.ID,
	}
}

// DefaultID returns the catalog's configured default policy ID.
func (c *Catalog) DefaultID() string {
	if c == nil || c.defaultID == "" {
		return DefaultPolicyID
	}
	return c.defaultID
}

// List returns the loaded PolicyDefinitions sorted by policy ID.
func (c *Catalog) List() []api.PolicyDefinition {
	if c == nil {
		c = DefaultCatalog()
	}
	ids := slices.Sorted(maps.Keys(c.policies))
	out := make([]api.PolicyDefinition, 0, len(ids))
	for _, id := range ids {
		out = append(out, c.policies[id].def)
	}
	return out
}

// LoadDir reads and validates all *.yaml and *.yml policy files in dir (#68, #73).
func LoadDir(dir string) (map[string]*Policy, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read policies directory %q: %w", dir, err)
	}
	policies := make(map[string]*Policy)
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasSuffix(name, ".yaml") && !strings.HasSuffix(name, ".yml") {
			continue
		}
		fullPath := filepath.Join(dir, name)
		pol, err := Load(fullPath)
		if err != nil {
			return nil, err
		}
		if _, exists := policies[pol.def.ID]; exists {
			return nil, fmt.Errorf("duplicate policy id %q in %q", pol.def.ID, fullPath)
		}
		policies[pol.def.ID] = pol
	}
	return policies, nil
}

// LoadCatalog builds a validated Policy Catalog from policiesDir and defaultPolicy (#68, #73).
// The built-in baseline-security policy is always available unless overridden by
// a policy file with id "baseline-security" in policiesDir.
//
// Only DefaultPoliciesDir may be missing, so that the gateway runs without any
// files. That logs a warning, because the built-in rules may be weaker than the
// ones in the directory that the operator meant.
func LoadCatalog(policiesDir, defaultPolicy string) (*Catalog, error) {
	def := Default()
	policies := map[string]*Policy{def.def.ID: def}

	dir := strings.TrimSpace(policiesDir)
	if dir != "" {
		dirPols, err := LoadDir(dir)
		if err != nil {
			if dir != DefaultPoliciesDir || !errors.Is(err, os.ErrNotExist) {
				return nil, err
			}
			slog.Warn("policies directory not found: only the built-in policy is loaded",
				"policiesDir", dir, "policy", DefaultPolicyID)
		} else {
			maps.Copy(policies, dirPols)
		}
	}
	if strings.TrimSpace(defaultPolicy) == "" {
		defaultPolicy = DefaultPolicyID
	}
	if _, ok := policies[defaultPolicy]; !ok {
		return nil, fmt.Errorf("default policy %q not found in loaded policies", defaultPolicy)
	}
	return &Catalog{
		policies:  policies,
		defaultID: defaultPolicy,
	}, nil
}

// Resolve returns the policy for id, or the catalog's default policy when id
// is empty. Unknown policy IDs return an api.ErrValidation error (#66, #67, #68).
func (c *Catalog) Resolve(id string) (*Policy, error) {
	if c == nil {
		c = DefaultCatalog()
	}
	target := strings.TrimSpace(id)
	if target == "" {
		target = c.defaultID
	}
	if pol, ok := c.policies[target]; ok {
		return pol, nil
	}
	// The ID comes from the client, so the message quotes at most 64 characters.
	return nil, fmt.Errorf("%w: unknown policy %.64q", api.ErrValidation, target)
}

// Definition returns the underlying PolicyDefinition.
func (p *Policy) Definition() api.PolicyDefinition {
	if p == nil {
		return Default().def
	}
	return p.def
}

// Load reads, parses, and validates a YAML policy file from path.
func Load(path string) (*Policy, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy file %q: %w", path, err)
	}
	p, err := ParseAndValidate(raw)
	if err != nil {
		return nil, fmt.Errorf("policy file %q: %w", path, err)
	}
	return p, nil
}

// ParseAndValidate parses YAML bytes into a PolicyDefinition and validates
// schemaVersion, identifiers, capabilities, evaluationDeadline, and rule expressions (#68, #69).
func ParseAndValidate(data []byte) (*Policy, error) {
	var def api.PolicyDefinition
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&def); err != nil {
		return nil, fmt.Errorf("parse policy YAML: %w", err)
	}
	// Decode reads one document. Ignoring the rest would drop rules silently.
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, errors.New("parse policy YAML: a policy file must hold exactly one YAML document")
	}
	if err := Validate(&def); err != nil {
		return nil, err
	}
	return &Policy{def: def}, nil
}

// Validate checks that def satisfies the static policy rules in #68 and #69.
func Validate(def *api.PolicyDefinition) error {
	if def == nil {
		return fmt.Errorf("policy is nil")
	}
	if def.SchemaVersion != api.SchemaVersionV1 {
		return fmt.Errorf("unsupported policy schemaVersion %q (expected %q)", def.SchemaVersion, api.SchemaVersionV1)
	}
	if strings.TrimSpace(def.ID) == "" {
		return fmt.Errorf("policy id is required")
	}
	if strings.TrimSpace(def.Version) == "" {
		return fmt.Errorf("policy version is required")
	}
	if len(def.Capabilities) == 0 {
		return fmt.Errorf("policy %q must declare at least one capability", def.ID)
	}
	declared := make(map[api.Capability]bool, len(def.Capabilities))
	for _, capName := range def.Capabilities {
		if !capName.IsValid() {
			return fmt.Errorf("policy %q declares unknown capability %q", def.ID, capName)
		}
		if declared[capName] {
			return fmt.Errorf("policy %q declares duplicate capability %q", def.ID, capName)
		}
		declared[capName] = true
	}
	if strings.TrimSpace(def.EvaluationDeadline) == "" {
		return fmt.Errorf("policy %q evaluationDeadline is required", def.ID)
	}
	d, err := time.ParseDuration(def.EvaluationDeadline)
	// Reports state the deadline in whole milliseconds, and 0 is not valid there.
	if err != nil || d < time.Millisecond {
		return fmt.Errorf("policy %q has invalid evaluationDeadline %q (expected at least 1ms)", def.ID, def.EvaluationDeadline)
	}
	def.ParsedDeadline = d

	if len(def.Violations) == 0 {
		return fmt.Errorf("policy %q must define at least one violation rule", def.ID)
	}
	if err := validateRuleMap(def.ID, "violation", def.Violations, declared); err != nil {
		return err
	}
	return validateRuleMap(def.ID, "annotation", def.Annotations, declared)
}

func validateRuleMap(policyID, kind string, rules map[string]api.PolicyRule, declared map[api.Capability]bool) error {
	for _, id := range slices.Sorted(maps.Keys(rules)) {
		if strings.TrimSpace(id) == "" {
			return fmt.Errorf("policy %q has a %s with an empty id", policyID, kind)
		}
		expr, err := parseExpression(rules[id].When)
		if err != nil {
			return fmt.Errorf("policy %q %s %q: %w", policyID, kind, id, err)
		}
		for _, refCap := range expr.referencedCapabilities() {
			if !refCap.IsValid() {
				return fmt.Errorf("policy %q %s %q references unknown capability %q", policyID, kind, id, refCap)
			}
			if !declared[refCap] {
				return fmt.Errorf("policy %q %s %q references undeclared capability %q", policyID, kind, id, refCap)
			}
		}
	}
	return nil
}

var (
	findingAnyHeaderRe = regexp.MustCompile(`^([a-z-]+)(?:\.checks\["([a-z-]+)"\])?\.findings\.any\(\s*[a-zA-Z_][a-zA-Z0-9_]*\s*=>\s*(.+)\)$`)
	findingAtomRe      = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*\.([a-zA-Z_.]+)\s*(==|!=)\s*"([^"]*)"$`)
	findingSizeRe      = regexp.MustCompile(`^([a-z-]+)(?:\.checks\["([a-z-]+)"\])?\.findings\.size\(\)\s*>\s*0$`)
	providerRunExprRe  = regexp.MustCompile(`^aggregateReport\.providerRuns\.any\(\s*[a-zA-Z_][a-zA-Z0-9_]*\s*=>\s*[a-zA-Z_][a-zA-Z0-9_]*\.(status|error\.code)\s*(==|!=)\s*"([^"]*)"\s*\)$`)
	capStatusClauseRe  = regexp.MustCompile(`^([a-z-]+)\.status\s*(==|!=)\s*"([^"]*)"$`)
)

type findingAtom struct {
	field string
	op    string
	value string
}

type findingClause struct {
	negated bool
	atoms   []findingAtom
}

type capStatusClause struct {
	capability api.Capability
	op         string
	value      string
}

type parsedExpr struct {
	target         string // "findings", "providerRuns", or "capStatus"
	capability     api.Capability
	check          api.Check
	field          string // "" for size() > 0
	op             string
	value          string
	findingClauses []findingClause
	capClauses     []capStatusClause
}

func (e *parsedExpr) referencedCapabilities() []api.Capability {
	if e.target == "findings" {
		return []api.Capability{e.capability}
	}
	if e.target == "capStatus" {
		out := make([]api.Capability, 0, len(e.capClauses))
		for _, c := range e.capClauses {
			out = append(out, c.capability)
		}
		return out
	}
	return nil
}

func splitTopLevelAnd(s string) ([]string, error) {
	var parts []string
	depth := 0
	inQuotes := false
	start := 0
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '"' && (i == 0 || s[i-1] != '\\') {
			inQuotes = !inQuotes
			continue
		}
		if inQuotes {
			continue
		}
		if ch == '(' {
			depth++
		} else if ch == ')' {
			depth--
			if depth < 0 {
				return nil, fmt.Errorf("unbalanced parentheses in %q", s)
			}
		} else if depth == 0 && i+1 < len(s) && s[i:i+2] == "&&" {
			parts = append(parts, strings.TrimSpace(s[start:i]))
			i++
			start = i + 1
		}
	}
	if depth != 0 || inQuotes {
		return nil, fmt.Errorf("unbalanced expression %q", s)
	}
	parts = append(parts, strings.TrimSpace(s[start:]))
	return parts, nil
}

// Every value a rule may compare a field with, for the fields that hold one of
// a fixed list. These lists match schema/provider-report.schema.json.
var (
	severityValues = []string{
		string(api.SeverityCritical), string(api.SeverityHigh), string(api.SeverityMedium),
		string(api.SeverityLow), string(api.SeverityInfo), string(api.SeverityUnknown),
	}
	findingTypeValues = []string{
		string(api.FindingTypeVulnerability), string(api.FindingTypeMalware), string(api.FindingTypeLicense),
		string(api.FindingTypeHealth), string(api.FindingTypeIntegrity), string(api.FindingTypeDependency),
	}
	statusValues = []string{
		string(api.CapabilityStatusCompleted), string(api.CapabilityStatusPartial),
		string(api.CapabilityStatusUndetermined), string(api.CapabilityStatusErrored),
	}
	// A run without an error has the empty code, so != "" means "any error".
	errorCodeValues = []string{
		"", string(api.ErrUnsupportedInput), string(api.ErrAuthFailed), string(api.ErrRateLimited),
		string(api.ErrTimeout), string(api.ErrUpstreamUnavailable), string(api.ErrMalformedResponse),
	}
)

// checkValue refuses a value that field can never have. A rule with a typo such
// as severity == "Critical" would never match, and so every artifact would pass.
func checkValue(field, value string, allowed []string) error {
	if slices.Contains(allowed, value) {
		return nil
	}
	return fmt.Errorf("unknown %s value %q (expected one of %q)", field, value, allowed)
}

// capabilityChecks lists the checks of each capability (see api.Check).
var capabilityChecks = map[api.Capability][]api.Check{
	api.CapabilityVulnerabilities: {api.CheckKnownVulnerabilities, api.CheckExploitability, api.CheckReachability},
	api.CapabilityThreats:         {api.CheckMalware, api.CheckTyposquatting, api.CheckInstallScripts, api.CheckObfuscation},
	api.CapabilityLicenses:        {api.CheckLicenseDetection, api.CheckLicenseCompatibility},
	api.CapabilityHealth:          {api.CheckMaintainerActivity, api.CheckScorecard, api.CheckAbandonment},
	api.CapabilityIntegrity:       {api.CheckSignatureVerification, api.CheckSLSAProvenance, api.CheckChecksumMatch},
	api.CapabilityDependencies:    {api.CheckDependencyGraph, api.CheckSBOMExtraction},
}

// checkBelongs refuses a check that capName does not have. No provider can ever
// evaluate such a rule. An empty chk means that the rule names no check, and
// validateRuleMap refuses an unknown capability.
func checkBelongs(capName api.Capability, chk api.Check, expr string) error {
	if chk == "" {
		return nil
	}
	if !chk.IsValid() {
		return fmt.Errorf("unknown check %q in expression %q", chk, expr)
	}
	if capName.IsValid() && !slices.Contains(capabilityChecks[capName], chk) {
		return fmt.Errorf("capability %q has no check %q in expression %q", capName, chk, expr)
	}
	return nil
}

// capabilityFindingType is the one type that the findings of a capability have.
var capabilityFindingType = map[api.Capability]api.FindingType{
	api.CapabilityVulnerabilities: api.FindingTypeVulnerability,
	api.CapabilityThreats:         api.FindingTypeMalware,
	api.CapabilityLicenses:        api.FindingTypeLicense,
	api.CapabilityHealth:          api.FindingTypeHealth,
	api.CapabilityIntegrity:       api.FindingTypeIntegrity,
	api.CapabilityDependencies:    api.FindingTypeDependency,
}

// checkFindingTypes refuses a rule whose conditions on f.type can never hold,
// such as type == "malware" under vulnerabilities. It would never match, and so
// every artifact would pass. A condition that always holds, such as
// type != "malware" there, changes nothing and is fine. validateRuleMap refuses
// an unknown capability.
func checkFindingTypes(capName api.Capability, clauses []findingClause, expr string) error {
	own, ok := capabilityFindingType[capName]
	if !ok {
		return nil
	}
	for _, clause := range clauses {
		allOnType, allHold := true, true
		for _, atom := range clause.atoms {
			if atom.field != "type" {
				allOnType = false
				continue
			}
			allHold = allHold && compareString(string(own), atom.op, atom.value)
		}
		// A plain clause fails with any condition that never holds. A negated
		// one fails when all its conditions always hold.
		if never := !clause.negated && !allHold || clause.negated && allOnType && allHold; never {
			return fmt.Errorf("expression %q never matches: every finding of capability %q has type %q", expr, capName, own)
		}
	}
	return nil
}

func parseFindingAtom(raw, fullNorm string) (findingAtom, error) {
	m := findingAtomRe.FindStringSubmatch(strings.TrimSpace(raw))
	if m == nil {
		return findingAtom{}, fmt.Errorf("unsupported policy expression %q", fullNorm)
	}
	field := m[1]
	if field != "severity" && field != "type" && field != "id" && field != "artifact.purl" {
		return findingAtom{}, fmt.Errorf("unsupported finding field %q in expression %q", field, fullNorm)
	}
	var err error
	switch field {
	case "severity":
		err = checkValue(field, m[3], severityValues)
	case "type":
		err = checkValue(field, m[3], findingTypeValues)
	}
	if err != nil {
		return findingAtom{}, err
	}
	return findingAtom{
		field: field,
		op:    m[2],
		value: m[3],
	}, nil
}

func parseExpression(raw string) (*parsedExpr, error) {
	norm := strings.Join(strings.Fields(raw), " ")
	if norm == "" {
		return nil, fmt.Errorf("missing 'when' expression")
	}
	if m := findingAnyHeaderRe.FindStringSubmatch(norm); m != nil {
		chk := api.Check(m[2])
		if err := checkBelongs(api.Capability(m[1]), chk, norm); err != nil {
			return nil, err
		}
		rawClauses, err := splitTopLevelAnd(strings.TrimSpace(m[3]))
		if err != nil || len(rawClauses) == 0 {
			return nil, fmt.Errorf("unsupported policy expression %q", norm)
		}
		clauses := make([]findingClause, 0, len(rawClauses))
		for _, rc := range rawClauses {
			if strings.HasPrefix(rc, "!(") && strings.HasSuffix(rc, ")") {
				inner := strings.TrimSpace(rc[2 : len(rc)-1])
				innerParts, err := splitTopLevelAnd(inner)
				if err != nil || len(innerParts) == 0 {
					return nil, fmt.Errorf("unsupported policy expression %q", norm)
				}
				atoms := make([]findingAtom, 0, len(innerParts))
				for _, ip := range innerParts {
					at, err := parseFindingAtom(ip, norm)
					if err != nil {
						return nil, err
					}
					atoms = append(atoms, at)
				}
				clauses = append(clauses, findingClause{negated: true, atoms: atoms})
			} else {
				at, err := parseFindingAtom(rc, norm)
				if err != nil {
					return nil, err
				}
				clauses = append(clauses, findingClause{negated: false, atoms: []findingAtom{at}})
			}
		}
		if err := checkFindingTypes(api.Capability(m[1]), clauses, norm); err != nil {
			return nil, err
		}
		return &parsedExpr{
			target:         "findings",
			capability:     api.Capability(m[1]),
			check:          chk,
			findingClauses: clauses,
		}, nil
	}
	if m := findingSizeRe.FindStringSubmatch(norm); m != nil {
		chk := api.Check(m[2])
		if err := checkBelongs(api.Capability(m[1]), chk, norm); err != nil {
			return nil, err
		}
		return &parsedExpr{
			target:     "findings",
			capability: api.Capability(m[1]),
			check:      chk,
		}, nil
	}
	if m := providerRunExprRe.FindStringSubmatch(norm); m != nil {
		allowed := statusValues
		if m[1] == "error.code" {
			allowed = errorCodeValues
		}
		if err := checkValue(m[1], m[3], allowed); err != nil {
			return nil, err
		}
		return &parsedExpr{
			target: "providerRuns",
			field:  m[1],
			op:     m[2],
			value:  m[3],
		}, nil
	}
	parts := strings.Split(norm, "||")
	clauses := make([]capStatusClause, 0, len(parts))
	for _, part := range parts {
		m := capStatusClauseRe.FindStringSubmatch(strings.TrimSpace(part))
		if m == nil {
			clauses = nil
			break
		}
		if err := checkValue("status", m[3], statusValues); err != nil {
			return nil, err
		}
		clauses = append(clauses, capStatusClause{
			capability: api.Capability(m[1]),
			op:         m[2],
			value:      m[3],
		})
	}
	if len(clauses) > 0 {
		return &parsedExpr{target: "capStatus", capClauses: clauses}, nil
	}
	return nil, fmt.Errorf("unsupported policy expression %q", norm)
}

type providerRunSummary struct {
	provider  string
	runID     string
	status    api.CapabilityStatus
	errorCode api.ErrorCode
}

// Evaluate runs the Policy against sub and returns a deterministic PolicyReport (#68, #72, #75).
func (p *Policy) Evaluate(sub api.Submission) *api.PolicyReport {
	def := p.Definition()
	runs := summarizeSelectedRuns(sub)
	capCoverage := computeCapabilityCoverage(def.Capabilities, sub.Reports)

	violations, unresolvedViolations := evaluateRules(def.Violations, sub, runs, capCoverage)
	annotations, unresolvedAnnotations := evaluateRules(def.Annotations, sub, runs, capCoverage)

	evidence := computeEvidenceStatus(sub.Reports, runs, capCoverage, slices.Concat(unresolvedViolations, unresolvedAnnotations))
	if evidence == api.EvidenceComplete && requestedProviderMissing(def, sub.AggregateReport) {
		evidence = api.EvidencePartial
	}
	if evidence == api.EvidenceUnavailable && len(violations) == 0 && len(unresolvedViolations) == 0 {
		// Nothing was scanned. A rule on statuses or provider runs matches
		// nothing then, and that must not count as a pass.
		unresolvedViolations = slices.Sorted(maps.Keys(def.Violations))
	}

	verdict := api.VerdictSatisfied
	if len(violations) > 0 {
		verdict = api.VerdictViolated
	} else if len(unresolvedViolations) > 0 {
		verdict = api.VerdictUndetermined
	}

	// Unresolved annotations are reported too, but never change the verdict. A
	// violation and an annotation may share an ID, which is then listed once.
	unresolved := slices.Concat(unresolvedViolations, unresolvedAnnotations)
	slices.Sort(unresolved)
	unresolved = slices.Compact(unresolved)

	aggID := "aggregate-" + sub.ID
	if sub.AggregateReport != nil && sub.AggregateReport.ID != "" {
		aggID = sub.AggregateReport.ID
	}

	return &api.PolicyReport{
		SchemaVersion:     api.SchemaVersionV1,
		ID:                "policy-report-" + sub.ID,
		SubmissionID:      sub.ID,
		AggregateReportID: aggID,
		Policy: api.PolicyReportRef{
			ID:      def.ID,
			Version: def.Version,
		},
		Artifact:         sub.Artifact,
		EvaluationStatus: api.EvaluationCompleted,
		EvidenceStatus:   evidence,
		PolicyVerdict:    verdict,
		UnresolvedRules:  unresolved,
		Violations:       violations,
		Annotations:      annotations,
	}
}

// requestedProviderMissing reports whether this gateway cannot run a provider
// that the policy requests: it is not registered, or its adapter is unusable.
// The policy asked for its answer, so the evidence is not complete without it.
// A requested provider that does not cover the artifact is not missing.
func requestedProviderMissing(def api.PolicyDefinition, agg *api.AggregateReport) bool {
	return agg != nil && slices.ContainsFunc(agg.Providers, func(sel api.ProviderSelection) bool {
		return !sel.Available && slices.Contains(def.Providers.Requested, sel.Slug)
	})
}

// summarizeSelectedRuns derives the status of each selected provider run from
// sub.Reports. A provider that the AggregateReport records as not selected was
// excluded before execution (#71, #72), so its report is not a run. The error
// code cannot tell the two apart: a selected provider may also refuse the
// artifact with unsupported_artifact_input once it runs, and that run failed.
// Without a recorded selection every report counts, which fails closed.
func summarizeSelectedRuns(sub api.Submission) []providerRunSummary {
	excluded := make(map[string]bool)
	if sub.AggregateReport != nil {
		for _, sel := range sub.AggregateReport.Providers {
			excluded[sel.Slug] = !sel.Selected
		}
	}
	var runs []providerRunSummary
	for _, rep := range sub.Reports {
		if excluded[rep.Provider] {
			continue
		}
		var (
			hasEvaluated    bool
			hasErrored      bool
			allCapCompleted = len(rep.Capabilities) > 0
			firstErrCode    api.ErrorCode
		)
		for _, capName := range slices.Sorted(maps.Keys(rep.Capabilities)) {
			capRep := rep.Capabilities[capName]
			if capRep.Status != api.CapabilityStatusCompleted {
				allCapCompleted = false
			}
			for _, chkName := range slices.Sorted(maps.Keys(capRep.Checks)) {
				chk := capRep.Checks[chkName]
				switch chk.Status {
				case api.CheckStatusEvaluated:
					hasEvaluated = true
				case api.CheckStatusErrored:
					hasErrored = true
					if firstErrCode == "" && chk.Error != nil {
						firstErrCode = chk.Error.Code
					}
				}
			}
		}
		status := api.CapabilityStatusUndetermined
		switch {
		case allCapCompleted:
			status = api.CapabilityStatusCompleted
		case hasEvaluated && hasErrored:
			status = api.CapabilityStatusPartial
		case hasErrored:
			status = api.CapabilityStatusErrored
		case hasEvaluated:
			status = api.CapabilityStatusPartial
		}
		runs = append(runs, providerRunSummary{
			provider:  rep.Provider,
			runID:     rep.ProviderRunID,
			status:    status,
			errorCode: firstErrCode,
		})
	}
	return runs
}

func computeCapabilityCoverage(declared []api.Capability, reports []api.ProviderReport) map[api.Capability]api.CapabilityStatus {
	cov := make(map[api.Capability]api.CapabilityStatus, len(declared))
	for _, capName := range declared {
		var hasCompleted, hasPartial, hasErrored bool
		for _, rep := range reports {
			cr, ok := rep.Capabilities[capName]
			if !ok {
				continue
			}
			switch cr.Status {
			case api.CapabilityStatusCompleted:
				hasCompleted = true
			case api.CapabilityStatusPartial:
				hasPartial = true
			case api.CapabilityStatusErrored:
				hasErrored = true
			}
		}
		switch {
		case hasCompleted:
			cov[capName] = api.CapabilityStatusCompleted
		case hasPartial:
			cov[capName] = api.CapabilityStatusPartial
		case hasErrored:
			cov[capName] = api.CapabilityStatusErrored
		default:
			cov[capName] = api.CapabilityStatusUndetermined
		}
	}
	return cov
}

// computeEvidenceStatus rates the evidence of the runs (Evaluate also looks at
// requested providers that could not run). It returns complete only when every selected provider run
// and every capability the policy declares completed (#75). A capability that no
// provider covers is missing evidence, even when no rule needs it.
func computeEvidenceStatus(
	reports []api.ProviderReport,
	runs []providerRunSummary,
	capCoverage map[api.Capability]api.CapabilityStatus,
	unresolved []string,
) api.EvidenceStatus {
	hasEvaluatedCheck := false
	for _, rep := range reports {
		for _, capRep := range rep.Capabilities {
			for _, chk := range capRep.Checks {
				if chk.Status == api.CheckStatusEvaluated {
					hasEvaluatedCheck = true
					break
				}
			}
		}
	}
	if len(runs) == 0 || !hasEvaluatedCheck {
		return api.EvidenceUnavailable
	}
	for _, r := range runs {
		if r.status != api.CapabilityStatusCompleted {
			return api.EvidencePartial
		}
	}
	for _, status := range capCoverage {
		if status != api.CapabilityStatusCompleted {
			return api.EvidencePartial
		}
	}
	if len(unresolved) > 0 {
		return api.EvidencePartial
	}
	return api.EvidenceComplete
}

func evaluateRules(
	rules map[string]api.PolicyRule,
	sub api.Submission,
	runs []providerRunSummary,
	capCoverage map[api.Capability]api.CapabilityStatus,
) ([]api.TriggeredRule, []string) {
	triggered := make([]api.TriggeredRule, 0)
	var unresolved []string

	for _, id := range slices.Sorted(maps.Keys(rules)) {
		rule := rules[id]
		expr, err := parseExpression(rule.When)
		if err != nil {
			unresolved = append(unresolved, id)
			continue
		}
		matches, isUnresolved := evalSingleRule(expr, sub, runs, capCoverage)
		if len(matches) > 0 {
			triggered = append(triggered, api.TriggeredRule{
				ID:          id,
				Description: rule.Description,
				Matches:     matches,
			})
		} else if isUnresolved {
			unresolved = append(unresolved, id)
		}
	}
	return triggered, unresolved
}

func evalSingleRule(
	expr *parsedExpr,
	sub api.Submission,
	runs []providerRunSummary,
	capCoverage map[api.Capability]api.CapabilityStatus,
) ([]api.RuleMatch, bool) {
	switch expr.target {
	case "findings":
		var matches []api.RuleMatch
		checkEvaluated := false
		for _, rep := range sub.Reports {
			capRep, ok := rep.Capabilities[expr.capability]
			if !ok {
				continue
			}
			for _, chkName := range slices.Sorted(maps.Keys(capRep.Checks)) {
				if expr.check != "" && chkName != expr.check {
					continue
				}
				chkRep := capRep.Checks[chkName]
				if chkRep.Status != api.CheckStatusEvaluated {
					continue
				}
				checkEvaluated = true
				for _, f := range chkRep.Findings {
					art := sub.Artifact
					if f.Artifact != nil {
						art = *f.Artifact
					}
					if !matchFinding(f, art, expr) {
						continue
					}
					matches = append(matches, api.RuleMatch{
						Artifact: art,
						Evidence: []api.RuleEvidence{{
							Type:             api.EvidenceFinding,
							Capability:       expr.capability,
							Check:            chkName,
							Provider:         rep.Provider,
							ProviderRunID:    rep.ProviderRunID,
							ProviderReportID: rep.ID,
							FindingID:        f.ID,
						}},
					})
				}
			}
		}
		if len(matches) > 0 {
			return matches, false
		}
		if expr.check != "" {
			return nil, !checkEvaluated
		}
		return nil, capCoverage[expr.capability] != api.CapabilityStatusCompleted

	case "providerRuns":
		var matches []api.RuleMatch
		for _, run := range runs {
			actual := string(run.status)
			if expr.field == "error.code" {
				actual = string(run.errorCode)
			}
			if compareString(actual, expr.op, expr.value) {
				matches = append(matches, api.RuleMatch{
					Artifact: sub.Artifact,
					Evidence: []api.RuleEvidence{{
						Type:          api.EvidenceProviderRun,
						Provider:      run.provider,
						ProviderRunID: run.runID,
						Status:        run.status,
						ErrorCode:     run.errorCode,
					}},
				})
			}
		}
		return matches, false

	case "capStatus":
		var matches []api.RuleMatch
		for _, clause := range expr.capClauses {
			if compareString(string(capCoverage[clause.capability]), clause.op, clause.value) {
				matches = append(matches, api.RuleMatch{
					Artifact: sub.Artifact,
					Evidence: capabilityEvidence(clause.capability, capCoverage[clause.capability], sub.Reports),
				})
			}
		}
		return matches, false
	}
	return nil, false
}

func capabilityEvidence(capName api.Capability, status api.CapabilityStatus, reports []api.ProviderReport) []api.RuleEvidence {
	// A missing capability has no provider to cite. The wire format requires an array.
	ev := make([]api.RuleEvidence, 0)
	for _, rep := range reports {
		cr, ok := rep.Capabilities[capName]
		if !ok || cr.Status != status {
			continue
		}
		var errCode api.ErrorCode
		for _, chkName := range slices.Sorted(maps.Keys(cr.Checks)) {
			if chk := cr.Checks[chkName]; chk.Error != nil && errCode == "" {
				errCode = chk.Error.Code
			}
		}
		ev = append(ev, api.RuleEvidence{
			Type:          api.EvidenceProviderRun,
			Capability:    capName,
			Provider:      rep.Provider,
			ProviderRunID: rep.ProviderRunID,
			Status:        cr.Status,
			ErrorCode:     errCode,
		})
	}
	return ev
}

func matchFindingAtom(f api.Finding, art api.ArtifactInput, atom findingAtom) bool {
	switch atom.field {
	case "severity":
		return compareString(string(f.Severity), atom.op, atom.value)
	case "type":
		return compareString(string(f.Type), atom.op, atom.value)
	case "id":
		return compareString(f.ID, atom.op, atom.value)
	case "artifact.purl":
		return compareString(art.PURL, atom.op, atom.value)
	default:
		return false
	}
}

func matchFinding(f api.Finding, art api.ArtifactInput, expr *parsedExpr) bool {
	if len(expr.findingClauses) == 0 {
		return true
	}
	for _, clause := range expr.findingClauses {
		allAtoms := true
		for _, atom := range clause.atoms {
			if !matchFindingAtom(f, art, atom) {
				allAtoms = false
				break
			}
		}
		if clause.negated {
			if allAtoms {
				return false
			}
		} else if !allAtoms {
			return false
		}
	}
	return true
}

func compareString(actual, op, expected string) bool {
	switch op {
	case "==":
		return actual == expected
	case "!=":
		return actual != expected
	default:
		return false
	}
}
