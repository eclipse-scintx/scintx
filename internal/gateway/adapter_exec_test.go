// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package gateway

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eclipse-scintx/scintx/adapter"
	"github.com/eclipse-scintx/scintx/adapter/ossindex"
	"github.com/eclipse-scintx/scintx/adapter/osv"
	"github.com/eclipse-scintx/scintx/api"
	"github.com/eclipse-scintx/scintx/internal/config"
)

// TestOrchestratorWithOSVAdapter verifies that NewOrchestratorWithAdapters
// executes the OSV adapter on PURL submissions, retries transient 429
// responses, and fails closed on unsupported digest-only artifacts (#94, #97).
func TestOrchestratorWithOSVAdapter(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"rate limited"}`))
			return
		}
		_, _ = w.Write([]byte(`{"vulns":[{"id":"GHSA-35jh-r3h4-6jhm","summary":"Command Injection in lodash","database_specific":{"severity":"HIGH"}}]}`))
	}))
	defer srv.Close()

	store := NewMemoryStore()
	osvAdapter := osv.NewAdapter(osv.Config{BaseURL: srv.URL}, srv.Client())
	orch := newOrchestrator(config.Default(), store, func(o *Orchestrator) {
		o.adapters = []adapter.ProviderAdapter{osvAdapter}
		o.retryBackoff = 0
		o.pollInterval = 10 * time.Millisecond
	})
	defer orch.Shutdown()

	t.Run("a 429 is retried and the finding is stored", func(t *testing.T) {
		sub, err := orch.Submit(context.Background(), api.ArtifactInput{PURL: "pkg:npm/lodash@4.17.20"})
		if err != nil {
			t.Fatalf("Submit failed: %v", err)
		}
		got := waitForStatus(t, store, sub.ID, api.SubmissionCompleted)
		if got.Attempts != 2 || len(got.Reports) != 1 {
			t.Fatalf("expected 2 attempts and 1 OSV report after 429 retry, got attempts=%d reports=%d", got.Attempts, len(got.Reports))
		}
		rep := got.Reports[osvReport]
		if rep.Provider != osv.AdapterSlug {
			t.Fatalf("unexpected OSV report: %+v", rep)
		}
		// Check the finding itself, not only how many there are.
		if ids := vulnFindingIDs(rep); len(ids) != 1 || ids[0] != "GHSA-35jh-r3h4-6jhm" {
			t.Fatalf("unexpected normalized findings on submission: %v", ids)
		}
	})

	t.Run("a digest-only artifact fails closed on attempt 1 with provenance", func(t *testing.T) {
		digestSub := mustSubmit(t, orch, api.ArtifactInput{
			Digest: &api.Digest{Algorithm: "sha256", Value: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
		})
		if fd := waitForStatus(t, store, digestSub.ID, api.SubmissionFailed); fd.Attempts != 1 || fd.Reason != api.ReasonUnsupportedArtifact || fd.Error == "" || len(fd.Reports) != 1 {
			t.Fatalf("expected 1 attempt, unsupported_artifact reason, and 1 provenance report on unsupported digest, got %+v", fd)
		}
	})
}

// TestOrchestratorWithOSVAndOSSIndexAdapters verifies multi-adapter successful
// responses, empty results, single-provider ecosystem routing, and unsupported
// PURL ecosystems across both OSV and OSS Index (#43, #96, #97).
func TestOrchestratorWithOSVAndOSSIndexAdapters(t *testing.T) {
	// cleanMode makes both stub providers answer "no findings".
	var cleanMode atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/query":
			if cleanMode.Load() {
				_, _ = w.Write([]byte(`{}`))
				return
			}
			_, _ = w.Write([]byte(`{"vulns":[{"id":"GHSA-35jh-r3h4-6jhm","summary":"Command Injection","database_specific":{"severity":"HIGH"}}]}`))
		case "/api/v3/component-report":
			if cleanMode.Load() {
				_, _ = w.Write([]byte(`[{"coordinates":"pkg:npm/lodash@4.17.21","vulnerabilities":[]}]`))
				return
			}
			_, _ = w.Write([]byte(`[{"coordinates":"pkg:npm/lodash@4.17.20","vulnerabilities":[{"id":"sonatype-2021-0001","title":"Command Injection","cvssScore":7.4,"cve":"CVE-2021-23337"}]}]`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	store := NewMemoryStore()
	osvAdapter := osv.NewAdapter(osv.Config{BaseURL: srv.URL}, srv.Client())
	ossAdapter := ossindex.NewAdapter(ossindex.Config{BaseURL: srv.URL, Token: "guide-pat"}, srv.Client())
	orch := newOrchestrator(config.Default(), store, func(o *Orchestrator) {
		o.adapters = []adapter.ProviderAdapter{osvAdapter, ossAdapter}
	})
	defer orch.Shutdown()

	t.Run("a vulnerable package gets a report from both providers", func(t *testing.T) {
		sub := mustSubmit(t, orch, api.ArtifactInput{PURL: "pkg:npm/lodash@4.17.20"})
		got := waitForStatus(t, store, sub.ID, api.SubmissionCompleted)
		if len(got.Reports) != 2 {
			t.Fatalf("expected 2 provider reports (osv + ossindex), got %d", len(got.Reports))
		}
		osvRep := got.Reports[osvReport]
		if osvRep.Provider != osv.AdapterSlug || osvRep.ProviderRunID != sub.ID+"-osv-1" || osvRep.AdapterVersion == "" {
			t.Fatalf("unexpected OSV provenance: %+v", osvRep)
		}
		if got.PolicyReport == nil || got.PolicyReport.PolicyVerdict != api.VerdictSatisfied ||
			len(got.PolicyReport.Annotations) != 1 || got.PolicyReport.Annotations[0].ID != "needs-review" ||
			len(got.PolicyReport.Annotations[0].Matches) != 2 {
			t.Fatalf("expected satisfied policy report with needs-review annotation citing both providers, got %+v", got.PolicyReport)
		}
		osvFindings := vulnCheck(osvRep).Findings
		if len(osvFindings) != 1 || osvFindings[0].ID != "GHSA-35jh-r3h4-6jhm" || osvFindings[0].Severity != api.SeverityHigh {
			t.Fatalf("unexpected OSV findings: %+v", osvFindings)
		}
		ossRep := got.Reports[ossIndexReport]
		if ossRep.Provider != ossindex.AdapterSlug || ossRep.ProviderRunID != sub.ID+"-ossindex-1" || ossRep.AdapterVersion == "" {
			t.Fatalf("unexpected OSS Index provenance: %+v", ossRep)
		}
		ossFindings := vulnCheck(ossRep).Findings
		if len(ossFindings) != 1 || ossFindings[0].ID != "sonatype-2021-0001" || ossFindings[0].Severity != api.SeverityHigh ||
			!slices.Equal(ossFindings[0].Identifiers, []string{"sonatype-2021-0001", "CVE-2021-23337"}) {
			t.Fatalf("unexpected OSS Index findings: %+v", ossFindings)
		}
	})

	t.Run("a clean package gets two reports with no findings (#97)", func(t *testing.T) {
		cleanMode.Store(true)
		defer cleanMode.Store(false)
		cleanSub := mustSubmit(t, orch, api.ArtifactInput{PURL: "pkg:npm/lodash@4.17.21"})
		cleanGot := waitForStatus(t, store, cleanSub.ID, api.SubmissionCompleted)
		if len(cleanGot.Reports) != 2 {
			t.Fatalf("expected 2 clean provider reports, got %d", len(cleanGot.Reports))
		}
		for _, rep := range cleanGot.Reports {
			if ids := vulnFindingIDs(rep); len(ids) != 0 {
				t.Fatalf("expected no findings on clean package, got %v in %+v", ids, rep)
			}
		}
		if cleanGot.PolicyReport == nil || cleanGot.PolicyReport.PolicyVerdict != api.VerdictSatisfied ||
			cleanGot.PolicyReport.EvidenceStatus != api.EvidenceComplete ||
			len(cleanGot.PolicyReport.Violations) != 0 || len(cleanGot.PolicyReport.Annotations) != 0 {
			t.Fatalf("expected satisfied policy report with complete evidence on clean package, got %+v", cleanGot.PolicyReport)
		}
	})

	t.Run("an ecosystem only OSV supports skips OSS Index (#96, #97)", func(t *testing.T) {
		vsxSub := mustSubmit(t, orch, api.ArtifactInput{PURL: "pkg:vscode-extension/acme/theme-pro@1.0.2?repository_url=https://open-vsx.org"})
		if got := waitForStatus(t, store, vsxSub.ID, api.SubmissionCompleted); len(got.Reports) != 1 {
			t.Fatalf("expected 1 report (osv only) for vscode-extension, got %d", len(got.Reports))
		}
	})

	t.Run("an unsupported PURL ecosystem fails closed and names the ecosystem (#97)", func(t *testing.T) {
		genSub := mustSubmit(t, orch, api.ArtifactInput{PURL: "pkg:generic/foo@1.0.0"})
		fg := waitForStatus(t, store, genSub.ID, api.SubmissionFailed)
		if fg.Attempts != 1 || fg.Reason != api.ReasonUnsupportedArtifact || len(fg.Reports) != 2 || !strings.Contains(vulnCheck(fg.Reports[osvReport]).Error.Message, `PURL ecosystem "generic"`) {
			t.Fatalf("expected 2 provenance reports naming generic ecosystem, got %+v", fg.Reports)
		}
		if fg.PolicyReport == nil || fg.PolicyReport.PolicyVerdict != api.VerdictUndetermined || fg.PolicyReport.EvidenceStatus != api.EvidenceUnavailable {
			t.Fatalf("expected undetermined policy report on unsupported ecosystem, got %+v", fg.PolicyReport)
		}
	})

	t.Run("a malformed PURL does not match ecosystem-scoped adapters", func(t *testing.T) {
		if matched := orch.matchAdapters(adapter.ArtifactInput{PURL: "not-a-purl"}, adapter.InputTypePURL, api.PolicyDefinition{}); len(matched) != 0 {
			t.Fatalf("expected no adapters to match a malformed PURL, got %d", len(matched))
		}
	})
}

type sizeCappedContentAdapter struct {
	maxBytes int64
}

func (a sizeCappedContentAdapter) Descriptor() adapter.AdapterDescriptor {
	return adapter.AdapterDescriptor{
		Slug:                   "capped-scanner",
		AdapterVersion:         "0.1.0",
		SupportedSchemaVersion: api.SchemaVersionV1,
		SupportedInputs: adapter.SupportedInputs{
			Types:           []adapter.ArtifactInputType{adapter.InputTypeContent},
			MaxContentBytes: a.maxBytes,
		},
		Capabilities: map[adapter.Capability]adapter.CapabilityDescriptor{
			adapter.CapabilityVulnerabilities: {Checks: []adapter.Check{adapter.CheckKnownVulnerabilities}},
		},
	}
}

func (sizeCappedContentAdapter) CheckAvailability(context.Context) adapter.AvailabilityStatus {
	return adapter.AvailabilityStatus{Available: true}
}

func (sizeCappedContentAdapter) Evaluate(_ context.Context, req adapter.EvaluationRequest) (*adapter.EvaluationResult, error) {
	return &adapter.EvaluationResult{
		Report: adapter.ProviderReport{
			SchemaVersion: api.SchemaVersionV1,
			Provider:      "capped-scanner",
			ProviderRunID: req.ProviderRunID,
			Capabilities: map[adapter.Capability]adapter.CapabilityReport{
				adapter.CapabilityVulnerabilities: adapter.NewCompletedCapabilityReport(adapter.CheckKnownVulnerabilities, nil),
			},
		},
	}, nil
}

func TestContentAdapterMaxContentBytesMatching(t *testing.T) {
	blobs, store := newTestBlobs(t), NewMemoryStore()
	orch := NewOrchestratorWithAdapters(config.Default(), store, blobs, nil, sizeCappedContentAdapter{maxBytes: 8})
	defer orch.Shutdown()

	small := submitContent(t, orch, []byte("12345678"))
	got := waitForStatus(t, store, small.ID, api.SubmissionCompleted)
	if len(got.Reports) != 1 {
		t.Fatalf("expected 8-byte upload to match and complete, got %+v", got)
	}
	if rep := got.Reports[0]; rep.ID != adapter.NewProviderReportID("capped-scanner", small.ID+"-capped-scanner-1") || rep.AdapterVersion != "0.1.0" {
		t.Fatalf("expected gateway to backfill missing report provenance, got %+v", rep)
	}

	large := submitContent(t, orch, []byte("123456789"))
	failed := waitForStatus(t, store, large.ID, api.SubmissionFailed)
	if len(failed.Reports) != 1 || !strings.Contains(vulnCheck(failed.Reports[0]).Error.Message, "content artifacts of 9 bytes") {
		t.Fatalf("expected 9-byte upload to fail closed naming size, got %+v", failed.Reports)
	}
}

func TestOrchestratorRespectsRetryAfterAndDeadline(t *testing.T) {
	for _, tc := range []struct {
		name       string
		headerFunc func() string
	}{
		{"seconds", func() string { return "1" }},
		{"http-date", func() string { return time.Now().UTC().Add(time.Second).Format(http.TimeFormat) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var calls []time.Time
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				mu.Lock()
				calls = append(calls, time.Now())
				n := len(calls)
				mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				if n == 1 {
					w.Header().Set("Retry-After", tc.headerFunc())
					w.WriteHeader(http.StatusTooManyRequests)
					_, _ = w.Write([]byte(`{"error":"rate limited"}`))
					return
				}
				_, _ = w.Write([]byte(`{}`))
			}))
			defer srv.Close()

			store := NewMemoryStore()
			osvAdapter := osv.NewAdapter(osv.Config{BaseURL: srv.URL}, srv.Client())
			orch := newOrchestrator(config.Default(), store, func(o *Orchestrator) {
				o.adapters = []adapter.ProviderAdapter{osvAdapter}
				o.retryBackoff = 10 * time.Millisecond
				o.pollInterval = 5 * time.Millisecond
			})
			defer orch.Shutdown()

			sub := mustSubmit(t, orch, api.ArtifactInput{PURL: "pkg:npm/lodash@4.17.21"})
			got := waitForStatus(t, store, sub.ID, api.SubmissionCompleted)
			mu.Lock()
			defer mu.Unlock()
			if len(calls) != 2 || got.Attempts != 2 {
				t.Fatalf("expected 2 calls and 2 attempts, got calls=%d attempts=%d", len(calls), got.Attempts)
			}
			if gap := calls[1].Sub(calls[0]); gap < time.Second {
				t.Fatalf("expected at least 1s between calls for %s, got %s", tc.name, gap)
			}
		})
	}

	t.Run("wait exceeding remaining deadline finishes provider as rate_limited", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			calls.Add(1)
			w.Header().Set("Retry-After", "60")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"rate limited"}`))
		}))
		defer srv.Close()

		store := NewMemoryStore()
		osvAdapter := osv.NewAdapter(osv.Config{BaseURL: srv.URL}, srv.Client())
		orch := newOrchestrator(config.Default(), store, func(o *Orchestrator) {
			o.adapters = []adapter.ProviderAdapter{osvAdapter}
			o.maxExecutionDuration = 2 * time.Second
			o.retryBackoff = 10 * time.Millisecond
			o.pollInterval = 5 * time.Millisecond
		})
		defer orch.Shutdown()

		sub := mustSubmit(t, orch, api.ArtifactInput{PURL: "pkg:npm/lodash@4.17.21"})
		got := waitForStatus(t, store, sub.ID, api.SubmissionFailed)
		if got.Attempts != 1 || calls.Load() != 1 || len(got.Reports) != 1 {
			t.Fatalf("expected 1 attempt, 1 call, and 1 report when Retry-After exceeds deadline, got attempts=%d calls=%d reports=%d",
				got.Attempts, calls.Load(), len(got.Reports))
		}
		chk := vulnCheck(got.Reports[0])
		if chk.Status != adapter.CheckStatusErrored || chk.Error == nil ||
			chk.Error.Code != adapter.ErrRateLimited || chk.Error.Retryable {
			t.Fatalf("expected non-retryable rate_limited check report, got %+v (error=%+v)", chk, chk.Error)
		}
	})
}

type stubSpecAdapter struct {
	desc adapter.AdapterDescriptor
	rep  adapter.ProviderReport
}

func (a stubSpecAdapter) Descriptor() adapter.AdapterDescriptor { return a.desc }

func (stubSpecAdapter) CheckAvailability(context.Context) adapter.AvailabilityStatus {
	return adapter.AvailabilityStatus{Available: true}
}

func (a stubSpecAdapter) Evaluate(_ context.Context, _ adapter.EvaluationRequest) (*adapter.EvaluationResult, error) {
	return &adapter.EvaluationResult{Report: a.rep}, nil
}

func TestDigestAdapterAlgorithmMatching(t *testing.T) {
	sha256Adapter := stubSpecAdapter{
		desc: adapter.AdapterDescriptor{
			Slug:                   "sha256-scanner",
			AdapterVersion:         "0.1.0",
			SupportedSchemaVersion: api.SchemaVersionV1,
			SupportedInputs: adapter.SupportedInputs{
				Types:            []adapter.ArtifactInputType{adapter.InputTypeDigest},
				DigestAlgorithms: []adapter.DigestAlgorithm{adapter.DigestSHA256},
			},
			Capabilities: map[adapter.Capability]adapter.CapabilityDescriptor{
				adapter.CapabilityThreats: {Checks: []adapter.Check{adapter.CheckMalware}},
			},
		},
		rep: adapter.ProviderReport{
			Capabilities: map[adapter.Capability]adapter.CapabilityReport{
				adapter.CapabilityThreats: adapter.NewCompletedCapabilityReport(adapter.CheckMalware, nil),
			},
		},
	}

	store := NewMemoryStore()
	orch := NewOrchestratorWithAdapters(config.Default(), store, nil, nil, sha256Adapter)
	defer orch.Shutdown()

	matchSub := mustSubmit(t, orch, api.ArtifactInput{
		Digest: &api.Digest{Algorithm: "sha256", Value: strings.Repeat("a", 64)},
	})
	if got := waitForStatus(t, store, matchSub.ID, api.SubmissionCompleted); len(got.Reports) != 1 || got.Reports[0].Provider != "sha256-scanner" {
		t.Fatalf("expected sha256 digest to match sha256-scanner, got %+v", got)
	}

	mismatchSub := mustSubmit(t, orch, api.ArtifactInput{
		Digest: &api.Digest{Algorithm: "sha512", Value: strings.Repeat("b", 128)},
	})
	failed := waitForStatus(t, store, mismatchSub.ID, api.SubmissionFailed)
	if failed.Reason != api.ReasonUnsupportedArtifact || len(failed.Reports) != 1 ||
		!strings.Contains(failed.Reports[0].Capabilities[adapter.CapabilityThreats].Checks[adapter.CheckMalware].Error.Message, `digest algorithm "sha512"`) {
		t.Fatalf("expected sha512 digest to fail closed naming algorithm, got %+v", failed)
	}
}

func TestCapabilityCoverageAndOutcomeRecording(t *testing.T) {
	noCapAdapter := stubSpecAdapter{
		desc: adapter.AdapterDescriptor{
			Slug:                   "empty-caps",
			AdapterVersion:         "0.1.0",
			SupportedSchemaVersion: api.SchemaVersionV1,
			SupportedInputs:        adapter.SupportedInputs{Types: []adapter.ArtifactInputType{adapter.InputTypePURL}},
		},
	}
	badSchemaAdapter := stubSpecAdapter{
		desc: adapter.AdapterDescriptor{
			Slug:                   "v2-scanner",
			AdapterVersion:         "0.1.0",
			SupportedSchemaVersion: "2",
			SupportedInputs:        adapter.SupportedInputs{Types: []adapter.ArtifactInputType{adapter.InputTypePURL}},
			Capabilities: map[adapter.Capability]adapter.CapabilityDescriptor{
				adapter.CapabilityVulnerabilities: {Checks: []adapter.Check{adapter.CheckKnownVulnerabilities}},
			},
		},
	}
	multiCapAdapter := stubSpecAdapter{
		desc: adapter.AdapterDescriptor{
			Slug:                   "multi-scanner",
			AdapterVersion:         "0.1.0",
			SupportedSchemaVersion: api.SchemaVersionV1,
			SupportedInputs:        adapter.SupportedInputs{Types: []adapter.ArtifactInputType{adapter.InputTypePURL}},
			Capabilities: map[adapter.Capability]adapter.CapabilityDescriptor{
				adapter.CapabilityVulnerabilities: {Checks: []adapter.Check{adapter.CheckKnownVulnerabilities, adapter.CheckExploitability}},
				adapter.CapabilityThreats:         {Checks: []adapter.Check{adapter.CheckMalware}},
			},
		},
		rep: adapter.ProviderReport{
			Capabilities: map[adapter.Capability]adapter.CapabilityReport{
				adapter.CapabilityVulnerabilities: adapter.NewCompletedCapabilityReport(adapter.CheckKnownVulnerabilities, nil),
			},
		},
	}

	store := NewMemoryStore()
	orch := NewOrchestratorWithAdapters(config.Default(), store, nil, nil, noCapAdapter, badSchemaAdapter, multiCapAdapter)
	defer orch.Shutdown()

	sub := mustSubmit(t, orch, api.ArtifactInput{PURL: "pkg:npm/lodash@4.17.21"})
	got := waitForStatus(t, store, sub.ID, api.SubmissionCompleted)
	if len(got.Reports) != 1 || got.Reports[0].Provider != "multi-scanner" {
		t.Fatalf("expected only multi-scanner to be dispatched, got %+v", got.Reports)
	}
	rep := got.Reports[0]
	vulnCap := rep.Capabilities[adapter.CapabilityVulnerabilities]
	if vulnCap.Status != adapter.CapabilityStatusPartial ||
		vulnCap.Checks[adapter.CheckExploitability].Status != adapter.CheckStatusNotEvaluated {
		t.Fatalf("expected missing check backfilled as not_evaluated and capability downgraded to partial, got %+v", vulnCap)
	}
	threatCap := rep.Capabilities[adapter.CapabilityThreats]
	if threatCap.Status != adapter.CapabilityStatusUndetermined ||
		threatCap.Checks[adapter.CheckMalware].Status != adapter.CheckStatusNotEvaluated {
		t.Fatalf("expected omitted capability backfilled as undetermined/not_evaluated, got %+v", threatCap)
	}

	t.Run("adapter returning empty capabilities fails closed", func(t *testing.T) {
		emptyRepAdapter := stubSpecAdapter{
			desc: badSchemaAdapter.desc,
		}
		emptyRepAdapter.desc.SupportedSchemaVersion = api.SchemaVersionV1
		s2 := NewMemoryStore()
		o2 := NewOrchestratorWithAdapters(config.Default(), s2, nil, nil, emptyRepAdapter)
		defer o2.Shutdown()

		sub2 := mustSubmit(t, o2, api.ArtifactInput{PURL: "pkg:npm/lodash@4.17.21"})
		failed := waitForStatus(t, s2, sub2.ID, api.SubmissionFailed)
		if len(failed.Reports) != 1 || vulnCheck(failed.Reports[0]).Status != adapter.CheckStatusErrored {
			t.Fatalf("expected empty capability report to fail closed with errored report, got %+v", failed)
		}
	})

	t.Run("policy denylist excludes denied provider", func(t *testing.T) {
		deniedAdapter := stubSpecAdapter{
			desc: adapter.AdapterDescriptor{
				Slug:                   "acme",
				AdapterVersion:         "0.1.0",
				SupportedSchemaVersion: api.SchemaVersionV1,
				SupportedInputs:        adapter.SupportedInputs{Types: []adapter.ArtifactInputType{adapter.InputTypePURL}},
				Capabilities: map[adapter.Capability]adapter.CapabilityDescriptor{
					adapter.CapabilityVulnerabilities: {Checks: []adapter.Check{adapter.CheckKnownVulnerabilities}},
				},
			},
		}
		s3 := NewMemoryStore()
		o3 := NewOrchestratorWithAdapters(config.Default(), s3, nil, nil, deniedAdapter, multiCapAdapter)
		defer o3.Shutdown()

		sub3 := mustSubmit(t, o3, api.ArtifactInput{PURL: "pkg:npm/lodash@4.17.21"})
		got3 := waitForStatus(t, s3, sub3.ID, api.SubmissionCompleted)
		if len(got3.Reports) != 1 || got3.Reports[0].Provider != "multi-scanner" {
			t.Fatalf("expected denylisted acme adapter to be excluded, got %+v", got3.Reports)
		}
	})
}

// TestAggregateReportStatesWhatHappened checks facts in the aggregate report
// that a reader cannot verify: when each provider ran, for how long, which
// time limit applied, and why no provider ran.
func TestAggregateReportStatesWhatHappened(t *testing.T) {
	const slowBy = 300 * time.Millisecond
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/query" {
			time.Sleep(slowBy)
			_, _ = w.Write([]byte(`{}`))
			return
		}
		_, _ = w.Write([]byte(`[{"coordinates":"pkg:npm/lodash@4.17.20","vulnerabilities":[]}]`))
	}))
	defer srv.Close()

	dir := t.TempDir()
	writePolicy := func(id, extra string) {
		t.Helper()
		body := "schemaVersion: \"1\"\nid: " + id + "\nname: " + id + "\nversion: 1.0.0\ndescription: test\n" +
			"capabilities: [vulnerabilities]\nviolations:\n  critical:\n    description: critical\n" +
			"    when: vulnerabilities.findings.any(f => f.severity == \"critical\")\nevaluationDeadline: 48h\n" + extra
		if err := os.WriteFile(filepath.Join(dir, id+".yaml"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writePolicy("long-deadline", "")
	writePolicy("deny-all", "providers:\n  denylist: [osv, ossindex]\n")
	writePolicy("requests-missing", "providers:\n  requested: [osv, not-installed]\n")
	writePolicy("allows-missing", "providers:\n  allowlist: [osv, not-installed]\n")

	cfg := config.Default()
	store := NewMemoryStore()
	orch := NewOrchestratorWithAdapters(cfg, store, nil, loadPolicies(t, dir),
		osv.NewAdapter(osv.Config{BaseURL: srv.URL}, srv.Client()),
		ossindex.NewAdapter(ossindex.Config{BaseURL: srv.URL, Token: "t"}, srv.Client()))
	defer orch.Shutdown()
	submit := func(t *testing.T, policyID string) api.Submission {
		t.Helper()
		sub, err := orch.SubmitWithPolicy(context.Background(), api.ArtifactInput{PURL: "pkg:npm/lodash@4.17.20"}, nil, policyID)
		if err != nil {
			t.Fatal(err)
		}
		return sub
	}

	t.Run("each run has its own time and the enforced deadline is reported", func(t *testing.T) {
		got := waitForStatus(t, store, submit(t, "long-deadline").ID, api.SubmissionCompleted)
		runs := map[string]api.ProviderRun{}
		for _, run := range got.AggregateReport.ProviderRuns {
			runs[run.Provider] = run
			if run.StartedAt.Before(got.AcceptedAt) || run.CompletedAt.After(*got.CompletedAt) ||
				run.CompletedAt.Sub(run.StartedAt).Milliseconds() != run.DurationMs {
				t.Errorf("inconsistent run times: %+v", run)
			}
		}
		if runs["osv"].DurationMs < slowBy.Milliseconds() || runs["ossindex"].DurationMs >= slowBy.Milliseconds() {
			t.Errorf("expected only osv to take %s, got osv=%dms ossindex=%dms", slowBy, runs["osv"].DurationMs, runs["ossindex"].DurationMs)
		}
		if ms := got.AggregateReport.Policy.EvaluationDeadlineMs; ms != DefaultMaxExecutionDuration.Milliseconds() {
			t.Errorf("got deadline %dms, want the enforced %s", ms, DefaultMaxExecutionDuration)
		}
	})

	// A requested provider must answer. An allowlist only permits one.
	for policyID, want := range map[string]api.EvidenceStatus{
		"requests-missing": api.EvidencePartial,
		"allows-missing":   api.EvidenceComplete,
	} {
		t.Run(policyID+" ends with "+string(want)+" evidence", func(t *testing.T) {
			got := waitForStatus(t, store, submit(t, policyID).ID, api.SubmissionCompleted)
			if got.PolicyVerdict != api.VerdictSatisfied || got.EvidenceStatus != want {
				t.Fatalf("got %q/%q, want satisfied/%s", got.PolicyVerdict, got.EvidenceStatus, want)
			}
		})
	}

	t.Run("a policy that excludes every provider is named as the reason", func(t *testing.T) {
		got := waitForStatus(t, store, submit(t, "deny-all").ID, api.SubmissionFailed)
		if got.Reason != api.ReasonNoProvidersConfigured || got.Error != policyExcludedReason || len(got.Reports) != 0 {
			t.Fatalf("got reason=%q error=%q reports=%+v", got.Reason, got.Error, got.Reports)
		}
		if got.PolicyVerdict != api.VerdictUndetermined || got.EvidenceStatus != api.EvidenceUnavailable {
			t.Fatalf("got %q/%q, want undetermined/unavailable", got.PolicyVerdict, got.EvidenceStatus)
		}
	})
}
