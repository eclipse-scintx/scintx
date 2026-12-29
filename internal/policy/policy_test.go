// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/eclipse-scintx/scintx/api"
)

func TestBaselineSecurityYAMLMatchesDefault(t *testing.T) {
	loaded, err := Load(filepath.Join("..", "..", "policies", "baseline-security.yaml"))
	if err != nil {
		t.Fatalf("Load(baseline-security.yaml) failed: %v", err)
	}
	if !reflect.DeepEqual(loaded.Definition(), Default().Definition()) {
		t.Fatalf("baseline-security.yaml drifted from Default():\nloaded:  %+v\ndefault: %+v", loaded.Definition(), Default().Definition())
	}
}

func TestLoadCatalogFromCustomDirectoryKeepsBaselineAndLoadsCustomPolicy(t *testing.T) {
	dir := t.TempDir()
	customYAML := `schemaVersion: "1"
id: strict-high
name: Strict High
version: 2.0.0
description: Reject high and critical vulnerabilities
capabilities:
  - vulnerabilities
violations:
  high-or-critical:
    description: High vulnerability detected
    when: vulnerabilities.findings.any(f => f.severity == "high")
evaluationDeadline: 5m
`
	if err := os.WriteFile(filepath.Join(dir, "strict-high.yaml"), []byte(customYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cat, err := LoadCatalog(dir, DefaultPolicyID)
	if err != nil {
		t.Fatalf("LoadCatalog failed: %v", err)
	}
	if len(cat.List()) != 2 {
		t.Fatalf("expected 2 policies in catalog (baseline-security + strict-high), got %d", len(cat.List()))
	}
	defPol, err := cat.Resolve("")
	if err != nil || defPol.Definition().ID != DefaultPolicyID {
		t.Fatalf("expected default policy %q, got %+v err=%v", DefaultPolicyID, defPol, err)
	}
	strictPol, err := cat.Resolve("strict-high")
	if err != nil || strictPol.Definition().Version != "2.0.0" {
		t.Fatalf("expected custom policy strict-high@2.0.0, got %+v err=%v", strictPol, err)
	}
}

func TestValidateRejectsInvalidPolicies(t *testing.T) {
	for _, tc := range []struct {
		name string
		yaml string
	}{
		{
			name: "undeclared capability referenced in violation",
			yaml: `schemaVersion: "1"
id: bad-policy
name: Bad
version: 1.0.0
capabilities: [vulnerabilities]
violations:
  malware-check:
    description: References threats without declaring it
    when: threats.checks["malware"].findings.size() > 0
evaluationDeadline: 30s
`,
		},
		{
			name: "missing capabilities",
			yaml: `schemaVersion: "1"
id: no-caps
name: Bad
version: 1.0.0
capabilities: []
violations:
  incomplete:
    description: Incomplete
    when: aggregateReport.providerRuns.any(r => r.status != "completed")
evaluationDeadline: 30s
`,
		},
		{
			// Reports state the deadline in whole milliseconds, at least 1.
			name: "deadline under one millisecond",
			yaml: `schemaVersion: "1"
id: too-short
name: Bad
version: 1.0.0
capabilities: [vulnerabilities]
violations:
  critical:
    description: Critical finding
    when: vulnerabilities.findings.any(f => f.severity == "critical")
evaluationDeadline: 500us
`,
		},
		{
			name: "unsupported expression syntax",
			yaml: `schemaVersion: "1"
id: bad-expr
name: Bad
version: 1.0.0
capabilities: [vulnerabilities]
violations:
  bad:
    description: Invalid expression
    when: vulnerabilities.findings.invalid()
evaluationDeadline: 30s
`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseAndValidate([]byte(tc.yaml)); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}

func TestEvaluateVerdictsViolationsAnnotationsAndEvidence(t *testing.T) {
	pol := Default()
	art := api.ArtifactInput{PURL: "pkg:npm/lodash@4.17.20"}

	cleanOSVReport := api.ProviderReport{
		SchemaVersion:  api.SchemaVersionV1,
		ID:             "report-sub-1-osv-1",
		ProviderRunID:  "sub-1-osv-1",
		Provider:       "osv",
		AdapterVersion: "0.1.0",
		Capabilities: map[api.Capability]api.CapabilityReport{
			api.CapabilityThreats: {
				Status: api.CapabilityStatusCompleted,
				Checks: map[api.Check]api.CheckReport{
					api.CheckMalware: {Status: api.CheckStatusEvaluated, Findings: []api.Finding{}},
				},
			},
			api.CapabilityVulnerabilities: {
				Status: api.CapabilityStatusCompleted,
				Checks: map[api.Check]api.CheckReport{
					api.CheckKnownVulnerabilities: {Status: api.CheckStatusEvaluated, Findings: []api.Finding{}},
				},
			},
		},
	}

	t.Run("clean completed evidence yields satisfied with no violations or annotations", func(t *testing.T) {
		rep := pol.Evaluate(api.Submission{
			ID:       "submission-11111111111111111111111111111111",
			Status:   api.SubmissionCompleted,
			Reason:   api.ReasonAllProvidersCompleted,
			Artifact: art,
			Reports:  []api.ProviderReport{cleanOSVReport},
		})
		if rep.PolicyVerdict != api.VerdictSatisfied || rep.EvidenceStatus != api.EvidenceComplete {
			t.Fatalf("got verdict=%q evidenceStatus=%q, want satisfied/complete", rep.PolicyVerdict, rep.EvidenceStatus)
		}
		if len(rep.Violations) != 0 || len(rep.Annotations) != 0 || len(rep.UnresolvedRules) != 0 {
			t.Fatalf("expected empty violations/annotations/unresolved, got %+v", rep)
		}
	})

	t.Run("high severity finding triggers needs-review annotation while keeping satisfied verdict", func(t *testing.T) {
		highReport := cleanOSVReport
		highReport.Capabilities = map[api.Capability]api.CapabilityReport{
			api.CapabilityThreats: cleanOSVReport.Capabilities[api.CapabilityThreats],
			api.CapabilityVulnerabilities: {
				Status: api.CapabilityStatusCompleted,
				Checks: map[api.Check]api.CheckReport{
					api.CheckKnownVulnerabilities: {
						Status: api.CheckStatusEvaluated,
						Findings: []api.Finding{{
							ID:       "GHSA-35jh-r3h4-6jhm",
							Type:     api.FindingTypeVulnerability,
							Severity: api.SeverityHigh,
							Title:    "Command Injection",
						}},
					},
				},
			},
		}
		rep := pol.Evaluate(api.Submission{
			ID:       "submission-22222222222222222222222222222222",
			Status:   api.SubmissionCompleted,
			Reason:   api.ReasonAllProvidersCompleted,
			Artifact: art,
			Reports:  []api.ProviderReport{highReport},
		})
		if rep.PolicyVerdict != api.VerdictSatisfied || len(rep.Violations) != 0 {
			t.Fatalf("expected satisfied with 0 violations, got %+v", rep)
		}
		if len(rep.Annotations) != 1 || rep.Annotations[0].ID != "needs-review" ||
			len(rep.Annotations[0].Matches) != 1 || rep.Annotations[0].Matches[0].Evidence[0].FindingID != "GHSA-35jh-r3h4-6jhm" {
			t.Fatalf("expected needs-review annotation with GHSA-35jh-r3h4-6jhm evidence, got %+v", rep.Annotations)
		}
	})

	t.Run("critical vulnerability and incomplete provider run trigger violated with finding and providerRun evidence", func(t *testing.T) {
		critReport := cleanOSVReport
		critReport.Capabilities = map[api.Capability]api.CapabilityReport{
			api.CapabilityThreats: cleanOSVReport.Capabilities[api.CapabilityThreats],
			api.CapabilityVulnerabilities: {
				Status: api.CapabilityStatusCompleted,
				Checks: map[api.Check]api.CheckReport{
					api.CheckKnownVulnerabilities: {
						Status: api.CheckStatusEvaluated,
						Findings: []api.Finding{{
							ID:       "CVE-2026-9999",
							Type:     api.FindingTypeVulnerability,
							Severity: api.SeverityCritical,
							Title:    "RCE",
						}},
					},
				},
			},
		}
		failedOSSReport := api.ProviderReport{
			SchemaVersion:  api.SchemaVersionV1,
			ID:             "report-sub-3-ossindex-1",
			ProviderRunID:  "sub-3-ossindex-1",
			Provider:       "ossindex",
			AdapterVersion: "0.1.0",
			Capabilities: map[api.Capability]api.CapabilityReport{
				api.CapabilityVulnerabilities: {
					Status: api.CapabilityStatusErrored,
					Checks: map[api.Check]api.CheckReport{
						api.CheckKnownVulnerabilities: {
							Status: api.CheckStatusErrored,
							Error:  &api.AdapterError{Code: api.ErrRateLimited, Message: "429", Retryable: true},
						},
					},
				},
			},
		}
		rep := pol.Evaluate(api.Submission{
			ID:       "submission-33333333333333333333333333333333",
			Status:   api.SubmissionPartial,
			Reason:   api.ReasonPartialProviderFailure,
			Artifact: art,
			Reports:  []api.ProviderReport{critReport, failedOSSReport},
		})
		if rep.PolicyVerdict != api.VerdictViolated || rep.EvidenceStatus != api.EvidencePartial {
			t.Fatalf("expected violated/partial, got verdict=%q evidence=%q", rep.PolicyVerdict, rep.EvidenceStatus)
		}
		if len(rep.Violations) != 2 || rep.Violations[0].ID != "critical-vulnerability" || rep.Violations[1].ID != "provider-run-incomplete" {
			t.Fatalf("expected critical-vulnerability and provider-run-incomplete violations, got %+v", rep.Violations)
		}
		runEv := rep.Violations[1].Matches[0].Evidence[0]
		if runEv.Type != api.EvidenceProviderRun || runEv.Provider != "ossindex" || runEv.ErrorCode != api.ErrRateLimited {
			t.Fatalf("unexpected providerRun evidence: %+v", runEv)
		}
	})

	t.Run("unsupported artifact or missing capability evidence yields undetermined", func(t *testing.T) {
		unsupportedReport := api.ProviderReport{
			SchemaVersion:  api.SchemaVersionV1,
			ID:             "report-sub-4-osv-1",
			ProviderRunID:  "sub-4-osv-1",
			Provider:       "osv",
			AdapterVersion: "0.1.0",
			Capabilities: map[api.Capability]api.CapabilityReport{
				api.CapabilityVulnerabilities: {
					Status: api.CapabilityStatusErrored,
					Checks: map[api.Check]api.CheckReport{
						api.CheckKnownVulnerabilities: {
							Status: api.CheckStatusErrored,
							Error:  &api.AdapterError{Code: api.ErrUnsupportedInput, Message: "unsupported"},
						},
					},
				},
			},
		}
		rep := pol.Evaluate(api.Submission{
			ID:       "submission-44444444444444444444444444444444",
			Status:   api.SubmissionFailed,
			Reason:   api.ReasonUnsupportedArtifact,
			Artifact: art,
			Reports:  []api.ProviderReport{unsupportedReport},
			AggregateReport: &api.AggregateReport{
				Providers: []api.ProviderSelection{{Slug: "osv", Selected: false}},
			},
		})
		if rep.PolicyVerdict != api.VerdictUndetermined || rep.EvidenceStatus != api.EvidenceUnavailable {
			t.Fatalf("expected undetermined/unavailable on unsupported artifact, got verdict=%q evidence=%q", rep.PolicyVerdict, rep.EvidenceStatus)
		}
		if !slices.Equal(rep.UnresolvedRules, []string{"critical-vulnerability", "known-malware"}) {
			t.Fatalf("unexpected unresolvedRules: %v", rep.UnresolvedRules)
		}

		// The same report from a selected provider is a run that failed.
		// Without a recorded selection the report counts too (fail closed).
		for name, agg := range map[string]*api.AggregateReport{
			"selected":     {Providers: []api.ProviderSelection{{Slug: "osv", Selected: true}}},
			"no selection": nil,
		} {
			rep := pol.Evaluate(api.Submission{
				Artifact:        art,
				Reports:         []api.ProviderReport{unsupportedReport},
				AggregateReport: agg,
			})
			if len(rep.Violations) != 1 || rep.Violations[0].ID != "provider-run-incomplete" {
				t.Fatalf("%s: expected provider-run-incomplete, got %+v", name, rep)
			}
		}
	})

	t.Run("FinalizeDefault populates aggregate and policy reports and preserves pinned policy", func(t *testing.T) {
		sub := api.Submission{
			ID:       "submission-55555555555555555555555555555555",
			Status:   api.SubmissionFailed,
			Reason:   api.ReasonMaxAttemptsExceeded,
			Artifact: art,
			Policy:   &api.PolicyReportRef{ID: "custom-policy", Version: "2.0.0"},
		}
		FinalizeDefault(&sub, api.GatewayInfo{}, time.Minute)
		if sub.AggregateReport == nil || sub.AggregateReport.Policy.ID != "custom-policy" {
			t.Fatalf("expected AggregateReport with custom-policy, got %+v", sub.AggregateReport)
		}
		if sub.PolicyReport == nil || sub.PolicyReport.Policy.ID != "custom-policy" || sub.PolicyReport.Policy.Version != "2.0.0" {
			t.Fatalf("expected PolicyReport with custom-policy 2.0.0, got %+v", sub.PolicyReport)
		}
		if sub.PolicyVerdict != api.VerdictUndetermined || sub.EvidenceStatus != api.EvidenceUnavailable {
			t.Fatalf("expected undetermined/unavailable, got verdict=%q evidence=%q", sub.PolicyVerdict, sub.EvidenceStatus)
		}
	})
}

func TestCapabilityEvidenceRequiresAnApplicableProvider(t *testing.T) {
	pol := Default()
	pol.def.Violations = map[string]api.PolicyRule{
		"licenses-required": {When: `licenses.status != "completed"`},
	}
	if err := Validate(&pol.def); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name       string
		capability api.Capability
		want       string
	}{
		{"no run", "", "[]"},
		{"unrelated run", api.CapabilityVulnerabilities, "[]"},
		{"license run", api.CapabilityLicenses, "license-provider"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sub := api.Submission{}
			if tc.capability != "" {
				sub.Reports = []api.ProviderReport{{
					Provider: "license-provider", ProviderRunID: "run",
					Capabilities: map[api.Capability]api.CapabilityReport{
						tc.capability: {Status: api.CapabilityStatusErrored},
					},
				}}
			}
			rep := pol.Evaluate(sub)
			if len(rep.Violations) != 1 || len(rep.Violations[0].Matches) != 1 {
				t.Fatalf("expected one license violation: %+v", rep)
			}
			evidence := rep.Violations[0].Matches[0].Evidence
			if tc.want == "[]" {
				wire, err := json.Marshal(evidence)
				if err != nil || string(wire) != "[]" {
					t.Fatalf("expected empty evidence array, got %s (%v)", wire, err)
				}
			} else if len(evidence) != 1 || evidence[0].Provider != tc.want || evidence[0].Capability != tc.capability {
				t.Fatalf("incorrect attribution: %+v", evidence)
			}
		})
	}
}

func TestCompletedCapabilityCitesOnlySupportingRuns(t *testing.T) {
	pol := Default()
	pol.def.Annotations = map[string]api.PolicyRule{
		"licensed": {When: `licenses.status == "completed"`},
	}
	run := func(provider string, status api.CapabilityStatus) api.ProviderReport {
		return api.ProviderReport{
			Provider: provider, ProviderRunID: provider + "-run",
			Capabilities: map[api.Capability]api.CapabilityReport{
				api.CapabilityLicenses: {Status: status},
			},
		}
	}
	good := run("good", api.CapabilityStatusCompleted)
	bad := run("bad", api.CapabilityStatusErrored)
	for _, reports := range [][]api.ProviderReport{{good}, {bad, good}} {
		rep := pol.Evaluate(api.Submission{Reports: reports})
		if len(rep.Annotations) != 1 || len(rep.Annotations[0].Matches) != 1 {
			t.Fatalf("expected a completed license match: %+v", rep)
		}
		evidence := rep.Annotations[0].Matches[0].Evidence
		if len(evidence) != 1 || evidence[0].ProviderRunID != "good-run" || evidence[0].Status != api.CapabilityStatusCompleted {
			t.Fatalf("expected only the supporting run, got %+v", evidence)
		}
	}
}

// TestNothingScannedNeverSatisfies covers rules that look only at statuses or
// provider runs. With no evidence they match nothing, which is not a pass.
func TestNothingScannedNeverSatisfies(t *testing.T) {
	for _, when := range []string{
		`vulnerabilities.status == "errored"`,
		`aggregateReport.providerRuns.any(r => r.status != "completed")`,
	} {
		pol := Default()
		pol.def.Violations = map[string]api.PolicyRule{"rule": {When: when}}
		if err := Validate(&pol.def); err != nil {
			t.Fatal(err)
		}
		rep := pol.Evaluate(api.Submission{})
		if rep.PolicyVerdict != api.VerdictUndetermined || rep.EvidenceStatus != api.EvidenceUnavailable || !slices.Equal(rep.UnresolvedRules, []string{"rule"}) {
			t.Errorf("%s: got %q/%q unresolved=%v, want undetermined/unavailable [rule]", when, rep.PolicyVerdict, rep.EvidenceStatus, rep.UnresolvedRules)
		}
	}
}
