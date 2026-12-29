// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package e2e

import (
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/eclipse-scintx/scintx/adapter"
	"github.com/eclipse-scintx/scintx/adapter/ossindex"
	"github.com/eclipse-scintx/scintx/adapter/osv"
	"github.com/eclipse-scintx/scintx/api"
)

// TestReferenceWorkflow covers the core client path: submit, watch status,
// read normalized reports, and read the policy decision with the rule that
// produced it.
func TestReferenceWorkflow(t *testing.T) {
	g := startReferenceGateway(t, NewFixtureHandler())

	t.Run("a successful submission moves from accepted to completed with normalized reports", func(t *testing.T) {
		created := submitJSON(t, g, `{"artifact":{"purl":"`+lodashPURL+`"}}`)
		if created.Status != api.SubmissionAccepted {
			t.Fatalf("POST status=%q, want %q", created.Status, api.SubmissionAccepted)
		}
		if created.Policy == nil || created.Policy.ID != "baseline-security" {
			t.Fatalf("expected pinned baseline-security policy, got %+v", created.Policy)
		}

		got := waitForTerminal(t, g, created.ID)
		if got.Status != api.SubmissionCompleted || got.Reason != api.ReasonAllProvidersCompleted {
			t.Fatalf("status=%q reason=%q, want completed/%s", got.Status, got.Reason, api.ReasonAllProvidersCompleted)
		}
		if got.ProviderSummary == nil || got.ProviderSummary.Selected != 2 || got.ProviderSummary.Completed != 2 {
			t.Fatalf("expected both providers to complete, got %+v", got.ProviderSummary)
		}
		if len(got.Reports) != 2 {
			t.Fatalf("expected 2 provider reports, got %d", len(got.Reports))
		}
		assertNormalizedFinding(t, got.Reports[0], osv.AdapterSlug, "GHSA-35jh-r3h4-6jhm", api.SeverityHigh)
		assertNormalizedFinding(t, got.Reports[1], ossindex.AdapterSlug, "CVE-2021-23337", api.SeverityHigh)

		status, report := getPolicyReport(t, g, created.ID)
		if status != http.StatusOK {
			t.Fatalf("GET /policy-report status=%d, want 200", status)
		}
		assertSatisfiedNeedsReview(t, report)
	})

	t.Run("reports stay unread while the scan is still running", func(t *testing.T) {
		hold := make(chan struct{})
		var releaseOnce sync.Once
		release := func() { releaseOnce.Do(func() { close(hold) }) }
		held := startReferenceGateway(t, holdScanRequests(NewFixtureHandler(), hold))
		// After the gateway, so that it runs first: the gateway cannot stop
		// while the scan is held.
		t.Cleanup(release)
		created := submitJSON(t, held, `{"artifact":{"purl":"`+lodashPURL+`"}}`)

		deadline := time.Now().Add(workflowWaitTimeout)
		for status := created.Status; status != api.SubmissionRunning; status = getSubmission(t, held, created.ID).Status {
			if isTerminal(status) || time.Now().After(deadline) {
				t.Fatalf("held scan status=%q, want running", status)
			}
			time.Sleep(5 * time.Millisecond)
		}
		if status, _ := getPolicyReport(t, held, created.ID); status != http.StatusConflict {
			t.Fatalf("GET /policy-report while running status=%d, want 409", status)
		}

		release()
		got := waitForTerminal(t, held, created.ID)
		if got.Status != api.SubmissionCompleted {
			t.Fatalf("after release status=%q, want completed", got.Status)
		}
		if status, _ := getPolicyReport(t, held, created.ID); status != http.StatusOK {
			t.Fatalf("GET /policy-report after completion status=%d, want 200", status)
		}
	})

	t.Run("a critical vulnerability violates the policy and names the rule and evidence", func(t *testing.T) {
		created := submitJSON(t, g, `{"artifact":{"purl":"`+log4jPURL+`"}}`)
		got := waitForTerminal(t, g, created.ID)
		if got.Status != api.SubmissionCompleted || got.PolicyVerdict != api.VerdictViolated {
			t.Fatalf("status=%q verdict=%q, want completed/violated", got.Status, got.PolicyVerdict)
		}
		_, report := getPolicyReport(t, g, created.ID)
		assertViolatedRule(t, report, "critical-vulnerability", "Artifact contains critical vulnerabilities")
	})

	t.Run("a malware finding violates known-malware and names that rule", func(t *testing.T) {
		created := submitJSON(t, g, `{"artifact":{"purl":"`+vscodeExtensionPURL+`"}}`)
		got := waitForTerminal(t, g, created.ID)
		if got.Status != api.SubmissionCompleted || got.PolicyVerdict != api.VerdictViolated {
			t.Fatalf("status=%q verdict=%q, want completed/violated", got.Status, got.PolicyVerdict)
		}
		_, report := getPolicyReport(t, g, created.ID)
		assertViolatedRule(t, report, "known-malware", "Artifact contains known malware")
	})

	t.Run("a clean artifact satisfies the policy with no rules", func(t *testing.T) {
		created := submitJSON(t, g, `{"artifact":{"purl":"pkg:npm/lodash@4.18.0"}}`)
		got := waitForTerminal(t, g, created.ID)
		if got.Status != api.SubmissionCompleted || got.PolicyVerdict != api.VerdictSatisfied {
			t.Fatalf("status=%q verdict=%q, want completed/satisfied", got.Status, got.PolicyVerdict)
		}
		_, report := getPolicyReport(t, g, created.ID)
		if report.PolicyVerdict != api.VerdictSatisfied || report.EvidenceStatus != api.EvidenceComplete ||
			len(report.Violations) != 0 || len(report.Annotations) != 0 || len(report.UnresolvedRules) != 0 {
			t.Fatalf("expected a clean satisfied report, got %+v", report)
		}
	})

	t.Run("an unsupported digest fails closed with an undetermined decision", func(t *testing.T) {
		created := submitJSON(t, g, `{"artifact":{"digest":{"algorithm":"sha256","value":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}}}`)
		got := waitForTerminal(t, g, created.ID)
		if got.Status != api.SubmissionFailed || got.Reason != api.ReasonUnsupportedArtifact {
			t.Fatalf("status=%q reason=%q, want failed/%s", got.Status, got.Reason, api.ReasonUnsupportedArtifact)
		}
		_, report := getPolicyReport(t, g, created.ID)
		if report.PolicyVerdict != api.VerdictUndetermined || report.EvidenceStatus != api.EvidenceUnavailable {
			t.Fatalf("verdict=%q evidence=%q, want undetermined/unavailable", report.PolicyVerdict, report.EvidenceStatus)
		}
		if len(report.UnresolvedRules) != 2 || report.UnresolvedRules[0] != "critical-vulnerability" || report.UnresolvedRules[1] != "known-malware" {
			t.Fatalf("expected unresolved critical-vulnerability and known-malware, got %v", report.UnresolvedRules)
		}
	})

	t.Run("submitting the same artifact twice creates two independent submissions", func(t *testing.T) {
		first := submitJSON(t, g, `{"artifact":{"purl":"`+lodashPURL+`"}}`)
		second := submitJSON(t, g, `{"artifact":{"purl":"`+lodashPURL+`"}}`)
		if first.ID == second.ID {
			t.Fatalf("duplicate submit reused id %s", first.ID)
		}

		gotFirst := waitForTerminal(t, g, first.ID)
		gotSecond := waitForTerminal(t, g, second.ID)
		if gotFirst.Status != api.SubmissionCompleted || gotSecond.Status != api.SubmissionCompleted {
			t.Fatalf("duplicate submits ended %q and %q, want both completed", gotFirst.Status, gotSecond.Status)
		}
		if gotFirst.PolicyVerdict != api.VerdictSatisfied || gotSecond.PolicyVerdict != api.VerdictSatisfied {
			t.Fatalf("duplicate submits verdicts %q and %q, want both satisfied", gotFirst.PolicyVerdict, gotSecond.PolicyVerdict)
		}
		if gotFirst.ID != first.ID || gotSecond.ID != second.ID {
			t.Fatalf("GET mixed submission ids: first=%s/%s second=%s/%s", first.ID, gotFirst.ID, second.ID, gotSecond.ID)
		}
		if len(gotFirst.Reports) != 2 || gotFirst.Reports[0].ProviderRunID != first.ID+"-osv-1" {
			t.Fatalf("first submission reports leaked or lost provenance: %+v", gotFirst.Reports)
		}
		if len(gotSecond.Reports) != 2 || gotSecond.Reports[0].ProviderRunID != second.ID+"-osv-1" {
			t.Fatalf("second submission reports leaked or lost provenance: %+v", gotSecond.Reports)
		}
	})
}

func TestReferenceWorkflowProviderFailure(t *testing.T) {
	t.Run("one provider failure ends partial and violates provider-run-incomplete", func(t *testing.T) {
		g := startReferenceGateway(t, failScanRequests(NewFixtureHandler(), false, true))
		created := submitJSON(t, g, `{"artifact":{"purl":"`+lodashPURL+`"}}`)
		got := waitForTerminal(t, g, created.ID)
		if got.Status != api.SubmissionPartial || got.Reason != api.ReasonPartialProviderFailure {
			t.Fatalf("status=%q reason=%q, want partial/%s", got.Status, got.Reason, api.ReasonPartialProviderFailure)
		}
		if len(got.Reports) != 2 {
			t.Fatalf("expected 2 reports, got %d", len(got.Reports))
		}
		assertNormalizedFinding(t, got.Reports[0], osv.AdapterSlug, "GHSA-35jh-r3h4-6jhm", api.SeverityHigh)
		ossCheck := got.Reports[1].Capabilities[api.CapabilityVulnerabilities].Checks[api.CheckKnownVulnerabilities]
		if got.Reports[1].Provider != ossindex.AdapterSlug || ossCheck.Error == nil || ossCheck.Error.Code != adapter.ErrAuthFailed {
			t.Fatalf("expected errored OSS Index report with %s, got %+v", adapter.ErrAuthFailed, got.Reports[1])
		}

		_, report := getPolicyReport(t, g, created.ID)
		if report.PolicyVerdict != api.VerdictViolated || report.EvidenceStatus != api.EvidencePartial {
			t.Fatalf("verdict=%q evidence=%q, want violated/partial", report.PolicyVerdict, report.EvidenceStatus)
		}
		assertViolatedRule(t, report, "provider-run-incomplete", "A selected provider run did not complete successfully")
		if report.Violations[0].Matches[0].Evidence[0].Type != api.EvidenceProviderRun ||
			report.Violations[0].Matches[0].Evidence[0].Provider != ossindex.AdapterSlug {
			t.Fatalf("expected provider-run evidence for ossindex, got %+v", report.Violations[0].Matches)
		}
	})

	// OSS Index covers rpm but refuses the epoch qualifier once it runs. That is
	// a failed run of a selected provider, so it must not pass as satisfied.
	t.Run("selected provider refusing the artifact violates provider-run-incomplete", func(t *testing.T) {
		g := startReferenceGateway(t, NewFixtureHandler())
		created := submitJSON(t, g, `{"artifact":{"purl":"pkg:rpm/rocky-linux/openssl@3.0.7-1.el9?epoch=1"}}`)
		got := waitForTerminal(t, g, created.ID)
		if got.Status != api.SubmissionPartial || got.Reason != api.ReasonPartialProviderFailure {
			t.Fatalf("status=%q reason=%q, want partial/%s", got.Status, got.Reason, api.ReasonPartialProviderFailure)
		}
		_, report := getPolicyReport(t, g, created.ID)
		assertViolatedRule(t, report, "provider-run-incomplete", "A selected provider run did not complete successfully")
		ev := report.Violations[0].Matches[0].Evidence[0]
		if ev.Provider != "ossindex" || ev.ErrorCode != api.ErrUnsupportedInput {
			t.Fatalf("expected ossindex unsupported-input evidence, got %+v", ev)
		}
		if report.EvidenceStatus != api.EvidencePartial {
			t.Fatalf("evidence=%q, want partial", report.EvidenceStatus)
		}
	})

	t.Run("every provider failure ends failed with all_providers_failed", func(t *testing.T) {
		g := startReferenceGateway(t, failScanRequests(NewFixtureHandler(), true, true))
		created := submitJSON(t, g, `{"artifact":{"purl":"`+lodashPURL+`"}}`)
		got := waitForTerminal(t, g, created.ID)
		if got.Status != api.SubmissionFailed || got.Reason != api.ReasonAllProvidersFailed {
			t.Fatalf("status=%q reason=%q, want failed/%s", got.Status, got.Reason, api.ReasonAllProvidersFailed)
		}
		if len(got.Reports) != 2 {
			t.Fatalf("expected 2 errored reports, got %d", len(got.Reports))
		}
		_, report := getPolicyReport(t, g, created.ID)
		if report.PolicyVerdict != api.VerdictViolated {
			t.Fatalf("verdict=%q, want violated", report.PolicyVerdict)
		}
		assertViolatedRule(t, report, "provider-run-incomplete", "A selected provider run did not complete successfully")
	})
}

func holdScanRequests(inner http.Handler, hold <-chan struct{}) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/query" || r.URL.Path == "/api/v3/component-report" {
			<-hold
		}
		inner.ServeHTTP(w, r)
	})
}

func failScanRequests(inner http.Handler, failOSV, failOSSIndex bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failOSV && r.URL.Path == "/v1/query" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if failOSSIndex && r.URL.Path == "/api/v3/component-report" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		inner.ServeHTTP(w, r)
	})
}

func assertNormalizedFinding(t *testing.T, report api.ProviderReport, provider, findingID string, severity api.Severity) {
	t.Helper()
	if report.Provider != provider || report.ProviderRunID == "" || report.AdapterVersion == "" {
		t.Fatalf("unexpected report provenance: %+v", report)
	}
	findings := report.Capabilities[api.CapabilityVulnerabilities].Checks[api.CheckKnownVulnerabilities].Findings
	if len(findings) == 0 || findings[0].ID != findingID || findings[0].Severity != severity {
		t.Fatalf("expected %s finding %s severity %s, got %+v", provider, findingID, severity, findings)
	}
}

func assertSatisfiedNeedsReview(t *testing.T, report api.PolicyReport) {
	t.Helper()
	if report.PolicyVerdict != api.VerdictSatisfied || report.EvidenceStatus != api.EvidenceComplete {
		t.Fatalf("verdict=%q evidence=%q, want satisfied/complete", report.PolicyVerdict, report.EvidenceStatus)
	}
	if len(report.Violations) != 0 || len(report.Annotations) != 1 || report.Annotations[0].ID != "needs-review" {
		t.Fatalf("expected needs-review annotation and no violations, got %+v", report)
	}
	if report.Annotations[0].Description != "Artifact has high-severity findings" {
		t.Fatalf("needs-review description=%q", report.Annotations[0].Description)
	}
	if len(report.Annotations[0].Matches) == 0 || len(report.Annotations[0].Matches[0].Evidence) == 0 ||
		report.Annotations[0].Matches[0].Evidence[0].Type != api.EvidenceFinding {
		t.Fatalf("expected finding evidence on needs-review, got %+v", report.Annotations[0].Matches)
	}
}

func assertViolatedRule(t *testing.T, report api.PolicyReport, ruleID, description string) {
	t.Helper()
	if report.PolicyVerdict != api.VerdictViolated {
		t.Fatalf("verdict=%q, want violated", report.PolicyVerdict)
	}
	for _, rule := range report.Violations {
		if rule.ID != ruleID {
			continue
		}
		if rule.Description != description {
			t.Fatalf("rule %s description=%q, want %q", ruleID, rule.Description, description)
		}
		if len(rule.Matches) == 0 || len(rule.Matches[0].Evidence) == 0 {
			t.Fatalf("rule %s has no evidence: %+v", ruleID, rule)
		}
		return
	}
	t.Fatalf("expected violation %s, got %+v", ruleID, report.Violations)
}
