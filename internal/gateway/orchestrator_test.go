// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package gateway

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eclipse-scintx/scintx/api"
	"github.com/eclipse-scintx/scintx/internal/config"
)

func TestOrchestratorSubmitAndStatus(t *testing.T) {
	cfg := config.Default()
	dsn := "file:" + filepath.ToSlash(filepath.Join(t.TempDir(), "test.db"))
	store, err := OpenStore(dsn)
	if err != nil {
		t.Fatalf("OpenStore failed: %v", err)
	}
	defer store.Close()

	orch := NewOrchestratorWithExecutor(cfg, store, nil, succeedingHook)
	defer orch.Shutdown()

	sub, err := orch.Submit(context.Background(), api.ArtifactInput{
		PURL: "pkg:npm/lodash@4.17.20",
	})
	if err != nil {
		t.Fatalf("Submit failed: %v", err)
	}
	orch.Wait()

	finalSub, ok, err := store.GetSubmission(context.Background(), sub.ID)
	if err != nil {
		t.Fatalf("GetSubmission failed: %v", err)
	}
	if !ok {
		t.Fatal("expected submission in store")
	}
	if finalSub.Status != api.SubmissionCompleted || finalSub.Reason != api.ReasonAllProvidersCompleted {
		t.Fatalf("expected status completed with reason %q, got status=%q reason=%q", api.ReasonAllProvidersCompleted, finalSub.Status, finalSub.Reason)
	}
	if finalSub.CompletedAt == nil {
		t.Fatal("expected completedAt timestamp")
	}
	if finalSub.Attempts != 1 {
		t.Fatalf("expected attempts=1, got %d", finalSub.Attempts)
	}
}

// TestNoExecutorFailsClosed checks the fail-closed rule. With no provider
// adapter installed nothing can scan the artifact, so the submission must
// end as "failed" with a clear public reason. It must never reach
// "completed", and it must not be retried (no adapter will appear later).
func TestNoExecutorFailsClosed(t *testing.T) {
	store := NewMemoryStore()
	orch := NewOrchestrator(config.Default(), store)
	defer orch.Shutdown()
	if orch.HasExecutor() {
		t.Fatal("expected no executor on a plain orchestrator")
	}

	sub, err := orch.Submit(context.Background(), api.ArtifactInput{PURL: "pkg:npm/lodash@4.17.20"})
	if err != nil {
		t.Fatalf("Submit failed: %v", err)
	}
	got := waitForStatus(t, store, sub.ID, api.SubmissionFailed)
	if got.Reason != api.ReasonNoProvidersConfigured || got.Error != noExecutorReason {
		t.Fatalf("got reason=%q error=%q, want reason=%q error=%q", got.Reason, got.Error, api.ReasonNoProvidersConfigured, noExecutorReason)
	}
	if got.Attempts != 1 {
		t.Fatalf("expected exactly one attempt, got %d", got.Attempts)
	}
	if got.CompletedAt == nil {
		t.Fatal("expected completedAt on a terminal submission")
	}
}

func TestMaxExecutionDurationTimeout(t *testing.T) {
	const (
		lease     = 10 * time.Millisecond
		timeLimit = 25 * time.Millisecond
	)
	store := NewMemoryStore()
	hook, _ := hangingHook()
	orch := newOrchestrator(config.Default(), store, withTestSettings(lease, timeLimit, hook))
	defer orch.Shutdown()

	sub, err := orch.Submit(context.Background(), api.ArtifactInput{PURL: "pkg:npm/lodash@4.17.20"})
	if err != nil {
		t.Fatal(err)
	}
	orch.Wait()

	got, ok, err := store.GetSubmission(context.Background(), sub.ID)
	if err != nil || !ok {
		t.Fatal(err)
	}
	if got.Status != api.SubmissionFailed || got.Reason != api.ReasonExecutionTimeout || !strings.Contains(got.Error, "timed out") {
		t.Fatalf("expected failed timeout status, got status=%q reason=%q error=%q", got.Status, got.Reason, got.Error)
	}
}

func TestShutdownReleasesActiveLeaseImmediately(t *testing.T) {
	dsn := "file:" + filepath.ToSlash(filepath.Join(t.TempDir(), "shutdown.db"))
	store, err := OpenStore(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	// The lease is far longer than the test runs. So a second claim can
	// only succeed when the shutdown released the lease.
	const lease = 30 * time.Second
	hook, started := hangingHook()
	orch := newOrchestrator(config.Default(), store, withTestSettings(lease, 0, hook))

	sub, err := orch.Submit(context.Background(), api.ArtifactInput{PURL: "pkg:npm/lodash@4.17.20"})
	if err != nil {
		t.Fatal(err)
	}
	<-started

	shutdownMidScan(orch)

	// ReleaseLease cleared lease_until, so another worker can claim the
	// submission at once.
	reclaimed, ok, err := store.ClaimNextSubmission(context.Background(), time.Now().UTC(), lease, DefaultMaxAttempts, nil)
	if err != nil || !ok || reclaimed.ID != sub.ID || reclaimed.Attempts != 2 {
		t.Fatalf("expected immediate re-claim after shutdown lease release, got ok=%v sub=%+v err=%v", ok, reclaimed, err)
	}
	// The shutdown must also record one interruption, so the cut-short
	// attempt does not count toward the attempt cap.
	if reclaimed.Interruptions != 1 {
		t.Fatalf("expected interruptions=1 after a graceful shutdown, got %d", reclaimed.Interruptions)
	}
}

func TestFixedWidthNanosecondOrdering(t *testing.T) {
	dsn := "file:" + filepath.ToSlash(filepath.Join(t.TempDir(), "order.db"))
	store, err := OpenStore(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	ctx := context.Background()
	// t1 ends in .500000000Z (RFC3339Nano formats as ".5Z"); t2 is 1ns later (".500000001Z").
	t1 := time.Date(2026, 11, 24, 0, 0, 0, 500_000_000, time.UTC)
	t2 := time.Date(2026, 11, 24, 0, 0, 0, 500_000_001, time.UTC)

	sub1 := api.Submission{SchemaVersion: "1", ID: api.NewID("submission"), Status: api.SubmissionAccepted, AcceptedAt: t1, Artifact: api.ArtifactInput{PURL: "pkg:npm/a@1.0.0"}}
	sub2 := api.Submission{SchemaVersion: "1", ID: api.NewID("submission"), Status: api.SubmissionAccepted, AcceptedAt: t2, Artifact: api.ArtifactInput{PURL: "pkg:npm/b@1.0.0"}}

	if err := store.PutSubmission(ctx, sub2); err != nil {
		t.Fatal(err)
	}
	if err := store.PutSubmission(ctx, sub1); err != nil {
		t.Fatal(err)
	}

	first, ok, err := store.ClaimNextSubmission(ctx, t2, time.Minute, 3, nil)
	if err != nil || !ok || first.ID != sub1.ID {
		t.Fatalf("expected sub1 (earlier by 1ns) to be claimed first, got %s (want %s)", first.ID, sub1.ID)
	}
}

// TestExhaustedSubmissionReportsItsGatewayAndDeadline checks the reports of a
// submission that fails at claim time. No adapter runs then, but the reports
// must still name the gateway and the time limit its attempts had.
func TestExhaustedSubmissionReportsItsGatewayAndDeadline(t *testing.T) {
	policiesDir := t.TempDir()
	short := strings.Replace(testPolicyYAML, "{{id}}", "short-deadline", 1)
	if err := os.WriteFile(filepath.Join(policiesDir, "short.yaml"), []byte(short), 0o600); err != nil {
		t.Fatal(err)
	}
	sqlStore, err := OpenStore("file:" + filepath.ToSlash(filepath.Join(t.TempDir(), "exhausted.db")))
	if err != nil {
		t.Fatal(err)
	}
	defer sqlStore.Close()
	for name, store := range map[string]Store{"memory": NewMemoryStore(), "sqlite": sqlStore} {
		t.Run(name, func(t *testing.T) {
			sub := api.Submission{
				SchemaVersion: api.SchemaVersionV1, ID: api.NewID("submission"), Status: api.SubmissionAccepted,
				AcceptedAt: time.Now().UTC(), Artifact: api.ArtifactInput{PURL: "pkg:npm/x@1.0.0"},
				Policy: &api.PolicyReportRef{ID: "short-deadline", Version: "1.0.0"},
			}
			ctx := context.Background()
			if err := store.PutSubmission(ctx, sub); err != nil {
				t.Fatal(err)
			}
			for range DefaultMaxAttempts {
				claimed, ok, err := store.ClaimNextSubmission(ctx, time.Now(), time.Minute, DefaultMaxAttempts, nil)
				if err != nil || !ok {
					t.Fatalf("claim failed: ok=%v err=%v", ok, err)
				}
				if err := store.ReleaseLease(ctx, claimed.ID, claimed.Attempts); err != nil {
					t.Fatal(err)
				}
			}
			cfg := config.Default()
			cfg.Gateway.InstanceID = "prod-eu-7"
			cfg.Gateway.Version = "9.9.9"
			cfg.Revision = "abc123"
			orch := newOrchestrator(cfg, store, withPolicies(loadPolicies(t, policiesDir)))
			defer orch.Shutdown()

			got := waitForStatus(t, store, sub.ID, api.SubmissionFailed)
			want := api.GatewayInfo{
				InstanceID: "prod-eu-7", Version: "9.9.9",
				Configuration: api.GatewayConfigRef{Revision: "abc123", SnapshotRef: "config-snapshot-abc123"},
			}
			if got.Reason != api.ReasonMaxAttemptsExceeded || got.AggregateReport == nil || got.AggregateReport.Gateway != want {
				t.Fatalf("expected max_attempts_exceeded from %+v, got %q %+v", want, got.Reason, got.AggregateReport)
			}
			if ms := got.AggregateReport.Policy.EvaluationDeadlineMs; ms != 30_000 {
				t.Fatalf("got deadline %dms, want the policy's 30s", ms)
			}
			// The reports come from the submission's own policy, not the built-in one.
			if caps := got.AggregateReport.Policy.Capabilities; !slices.Equal(caps, []api.Capability{api.CapabilityVulnerabilities}) {
				t.Fatalf("got capabilities %v, want those of the policy", caps)
			}
			rep := got.PolicyReport
			if rep == nil || rep.Policy != *sub.Policy || !slices.Equal(rep.UnresolvedRules, []string{"critical"}) {
				t.Fatalf("got policy report %+v, want the unresolved rule of %+v", rep, *sub.Policy)
			}
			if got.PolicyVerdict != api.VerdictUndetermined || got.EvidenceStatus != api.EvidenceUnavailable || got.ProviderSummary == nil {
				t.Fatalf("got %q, %q, %+v, want undetermined, unavailable and a summary", got.PolicyVerdict, got.EvidenceStatus, got.ProviderSummary)
			}
		})
	}
}

// A submission whose policy is gone must not be judged by the default policy,
// which can be weaker. No provider may run for it either.
func TestSubmissionWhosePolicyIsGoneFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name   string
		claims int // Attempts used up before this gateway starts.
		reason api.SubmissionReason
	}{
		{"at the next attempt", 0, api.ReasonInternalError},
		{"with no attempt left", DefaultMaxAttempts, api.ReasonMaxAttemptsExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			store := NewMemoryStore()
			sub := api.Submission{
				SchemaVersion: api.SchemaVersionV1, ID: api.NewID("submission"), Status: api.SubmissionAccepted,
				AcceptedAt: time.Now().UTC(), Artifact: api.ArtifactInput{PURL: "pkg:npm/x@1.0.0"},
				Policy: &api.PolicyReportRef{ID: "removed", Version: "2.0.0"},
			}
			if err := store.PutSubmission(ctx, sub); err != nil {
				t.Fatal(err)
			}
			for range tc.claims {
				claimed, ok, err := store.ClaimNextSubmission(ctx, time.Now(), time.Minute, DefaultMaxAttempts, nil)
				if err != nil || !ok {
					t.Fatalf("claim failed: ok=%v err=%v", ok, err)
				}
				if err := store.ReleaseLease(ctx, claimed.ID, claimed.Attempts); err != nil {
					t.Fatal(err)
				}
			}
			var ran atomic.Bool
			orch := newOrchestrator(config.Default(), store, withTestSettings(0, 0, func(context.Context, api.Submission) error {
				ran.Store(true)
				return nil
			}))
			defer orch.Shutdown()

			got := waitForStatus(t, store, sub.ID, api.SubmissionFailed)
			if ran.Load() || got.Reason != tc.reason {
				t.Fatalf("ran=%v reason=%q, want no run and %q", ran.Load(), got.Reason, tc.reason)
			}
			if got.PolicyVerdict != api.VerdictUndetermined || got.EvidenceStatus != api.EvidenceUnavailable {
				t.Fatalf("got %q/%q, want undetermined/unavailable", got.PolicyVerdict, got.EvidenceStatus)
			}
			if rep := got.PolicyReport; rep.Policy != *sub.Policy || rep.EvaluationStatus != api.EvaluationFailed {
				t.Fatalf("got policy report %+v, want a failed evaluation of %+v", rep, *sub.Policy)
			}
			if agg := got.AggregateReport; agg.Policy.ID != "removed" || len(agg.Policy.Capabilities) != 0 || len(agg.Providers) != 0 {
				t.Fatalf("got aggregate report %+v, want only the ID of the removed policy", agg)
			}
		})
	}
}

const testPolicyYAML = `schemaVersion: "1"
id: {{id}}
name: Test
version: 1.0.0
capabilities: [vulnerabilities]
violations:
  critical:
    description: Critical finding
    when: vulnerabilities.findings.any(f => f.severity == "critical")
evaluationDeadline: 30s
`
