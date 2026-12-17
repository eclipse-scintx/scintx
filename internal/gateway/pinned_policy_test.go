// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/eclipse-scintx/scintx/api"
	"github.com/eclipse-scintx/scintx/internal/config"
	"github.com/eclipse-scintx/scintx/internal/policy"
)

func TestPinnedPolicySurvivesClaimAndRestart(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	const custom = `schemaVersion: "1"
id: strict
version: "2"
capabilities: [licenses]
evaluationDeadline: 2m
violations:
  license-required:
    when: licenses.status != "completed"
`
	if err := os.WriteFile(filepath.Join(dir, "strict.yaml"), []byte(custom), 0600); err != nil {
		t.Fatal(err)
	}
	catalog, err := policy.LoadCatalog(dir, "strict")
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"resume", "exhausted", "memory-exhausted"} {
		t.Run(scenario, func(t *testing.T) {
			database := filepath.Join(t.TempDir(), "queue.db")
			open := func() Store {
				if scenario == "memory-exhausted" {
					return NewMemoryStore()
				}
				store, err := OpenSQLStore(database)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = store.Close() })
				return store
			}
			store := open()
			// Submit without workers so the policy catalog can change before execution.
			producer := &Orchestrator{cfg: config.Default(), policies: catalog, store: store}
			receipt, err := producer.Submit(ctx, api.ArtifactInput{PURL: "pkg:npm/left-pad@1.3.0"})
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			first, ok, err := store.ClaimNextSubmission(ctx, now, time.Second, 1)
			if err != nil || !ok || first.ID != receipt.ID {
				t.Fatalf("first claim: %v, %v", ok, err)
			}
			// Mutating a claimed copy must not change the persisted rules.
			delete(first.PolicySnapshot.Violations, "license-required")
			first.PolicySnapshot.Capabilities[0] = api.CapabilityThreats
			if sql, ok := store.(*SQLStore); ok {
				if err := sql.Close(); err != nil {
					t.Fatal(err)
				}
				store = open()
			}
			now = now.Add(2 * time.Second)
			if scenario == "resume" {
				sub, ok, err := store.ClaimNextSubmission(ctx, now, time.Second, 3)
				if err != nil || !ok {
					t.Fatalf("reclaim: %v, %v", ok, err)
				}
				consumer := &Orchestrator{cfg: config.Default(), policies: policy.DefaultCatalog()}
				consumer.finalizeTerminalReports(&sub)
				checkLicensePolicy(t, sub)
				return
			}
			if _, ok, err := store.ClaimNextSubmission(ctx, now, time.Second, 1); err != nil || ok {
				t.Fatalf("exhausted claim: %v, %v", ok, err)
			}
			terminal, ok, err := store.GetSubmission(ctx, receipt.ID)
			if err != nil || !ok || terminal.Reason != api.ReasonMaxAttemptsExceeded {
				t.Fatalf("expected exhausted submission: %+v, %v", terminal, err)
			}
			checkLicensePolicy(t, terminal)
		})
	}
}

func checkLicensePolicy(t *testing.T, sub api.Submission) {
	t.Helper()
	report := sub.PolicyReport
	if report == nil || report.Policy != *sub.Policy || report.PolicyVerdict != api.VerdictViolated ||
		len(report.Violations) != 1 || report.Violations[0].ID != "license-required" {
		t.Fatalf("original policy did not run: %+v", report)
	}
	summary := sub.AggregateReport.Policy
	if summary.ID != "strict" || summary.Version != "2" || summary.EvaluationDeadlineMs != 120000 ||
		len(summary.Capabilities) != 1 || summary.Capabilities[0] != api.CapabilityLicenses {
		t.Fatalf("wrong aggregate policy: %+v", summary)
	}
	data, err := json.Marshal(sub)
	if err != nil || bytes.Contains(data, []byte("licenses.status")) || bytes.Contains(data, []byte("policySnapshot")) {
		t.Fatalf("private policy exposed in API JSON or encoding failed: %v", err)
	}
}

func TestLegacyPolicyRequiresExactVersion(t *testing.T) {
	o := &Orchestrator{policies: policy.DefaultCatalog()}
	ref := api.PolicyReportRef{ID: policy.DefaultPolicyID, Version: "1.0.0"}
	sub := api.Submission{Policy: &ref}
	if o.policyFor(sub) == nil {
		t.Fatal("version present in catalog should still resolve")
	}
	ref.Version = "0.1.0"
	if o.policyFor(sub) != nil {
		t.Fatal("resolved a different version of a legacy policy")
	}
	o.finalizeTerminalReports(&sub)
	if sub.PolicyReport.EvaluationStatus != api.EvaluationFailed ||
		sub.PolicyVerdict != api.VerdictUndetermined || sub.EvidenceStatus != api.EvidenceUnavailable {
		t.Fatalf("evaluated an unavailable policy: %+v", sub.PolicyReport)
	}
}

func TestStoredPolicyMustMatchReference(t *testing.T) {
	def := policy.Default().Definition()
	sub := api.Submission{
		Policy:         &api.PolicyReportRef{ID: def.ID, Version: "different"},
		PolicySnapshot: &def,
	}
	payload, err := encodeSubmission(sub)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = decodeSubmission(string(payload)); err == nil {
		t.Fatal("stored snapshot disagreeing with the reference must not execute")
	}
}
