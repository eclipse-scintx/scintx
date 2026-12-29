// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package gateway

import (
	"context"
	"errors"
	"fmt"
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

	"net/http"
	"net/http/httptest"
)

// These tests cover guards that change nothing while all goes well. Each one
// fails when its guard is removed.

// faultyStore delays claims and replaces lease renewals.
type faultyStore struct {
	Store
	claimDelay time.Duration
	renew      func(ctx context.Context) error
}

func (s faultyStore) ClaimNextSubmission(ctx context.Context, now time.Time, d time.Duration, maxAttempts int, finalize func(*api.Submission)) (api.Submission, bool, error) {
	sub, ok, err := s.Store.ClaimNextSubmission(ctx, now, d, maxAttempts, finalize)
	if ok {
		time.Sleep(s.claimDelay)
	}
	return sub, ok, err
}

func (s faultyStore) RenewLease(ctx context.Context, _ string, _ int, _ time.Time, _ time.Duration) error {
	return s.renew(ctx)
}

// scanTimeUntilLeaseLost runs a scan that never ends by itself and returns how
// long it ran before the heartbeat canceled it.
func scanTimeUntilLeaseLost(t *testing.T, store Store, lease time.Duration) time.Duration {
	t.Helper()
	ran := make(chan time.Duration, 1)
	hook := func(ctx context.Context, _ api.Submission) error {
		start := time.Now()
		<-ctx.Done()
		select {
		case ran <- time.Since(start):
		default: // A later attempt.
		}
		return ctx.Err()
	}
	// The hour between polls keeps a second attempt from starting.
	orch := newOrchestrator(config.Default(), store, withTestSettings(lease, testWaitTimeout, hook), withPollInterval(time.Hour))
	defer orch.Shutdown()
	mustSubmit(t, orch, api.ArtifactInput{PURL: "pkg:npm/a@1.0.0"})
	select {
	case d := <-ran:
		return d
	case <-time.After(2 * testWaitTimeout):
		t.Fatal("the scan was never canceled")
		return 0
	}
}

func TestHeartbeatStopsAScanThatLostItsLease(t *testing.T) {
	const lease = 900 * time.Millisecond
	t.Run("a newer attempt owns the submission", func(t *testing.T) {
		store := faultyStore{Store: NewMemoryStore(), renew: func(context.Context) error { return ErrStaleAttempt }}
		// The first renewal, after a third of the lease, must end the scan.
		if d := scanTimeUntilLeaseLost(t, store, lease); d > lease*3/4 {
			t.Fatalf("the scan ran %s, want it stopped at the first renewal", d)
		}
	})
	t.Run("the lease counts from before the claim", func(t *testing.T) {
		// The claim answers late. By then two thirds of the lease are gone.
		store := faultyStore{Store: NewMemoryStore(), claimDelay: lease * 2 / 3, renew: func(context.Context) error { return errors.New("no database") }}
		if d := scanTimeUntilLeaseLost(t, store, lease); d > lease*3/4 {
			t.Fatalf("the scan ran %s, past the lease in the store", d)
		}
	})
	t.Run("a renewal that hangs", func(t *testing.T) {
		store := faultyStore{Store: NewMemoryStore(), renew: func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }}
		if d := scanTimeUntilLeaseLost(t, store, lease); d > 2*lease {
			t.Fatalf("the scan ran %s, want about one lease", d)
		}
	})
}

// Only SQLite stores a lease as wall-clock text (see leaseDeadlineReached).
func TestWallClockLeasesPerStore(t *testing.T) {
	for name, tc := range map[string]struct {
		store Store
		want  bool
	}{
		"memory":     {NewMemoryStore(), false},
		"sqlite":     {&SQLStore{}, true},
		"postgresql": {&SQLStore{postgres: true}, false},
	} {
		if got := (&Orchestrator{store: tc.store}).storeFollowsWallClock(); got != tc.want {
			t.Errorf("%s: storeFollowsWallClock() = %v, want %v", name, got, tc.want)
		}
	}
}

func TestShutdownLetsTheRunningScanFinish(t *testing.T) {
	store := NewMemoryStore()
	started := make(chan struct{})
	hook := func(ctx context.Context, _ api.Submission) error {
		close(started)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
			return nil
		}
	}
	orch := newOrchestrator(config.Default(), store, withTestSettings(0, 0, hook))
	sub := mustSubmit(t, orch, api.ArtifactInput{PURL: "pkg:npm/a@1.0.0"})
	<-started
	orch.Shutdown()
	// No waiting here: the server closes the store as soon as Shutdown returns.
	if got, _, _ := store.GetSubmission(context.Background(), sub.ID); got.Status != api.SubmissionCompleted {
		t.Fatalf("status %q after Shutdown, want completed", got.Status)
	}
}

func TestShutdownClaimsNothingNew(t *testing.T) {
	cfg := config.Default()
	cfg.Gateway.Workers = 1
	started, release := make(chan struct{}, 4), make(chan struct{})
	var scans atomic.Int32
	hook := func(context.Context, api.Submission) error {
		scans.Add(1)
		started <- struct{}{}
		<-release
		return nil
	}
	orch := newOrchestrator(cfg, NewMemoryStore(), withTestSettings(0, 0, hook))
	for range 4 {
		mustSubmit(t, orch, api.ArtifactInput{PURL: "pkg:npm/a@1.0.0"})
	}
	<-started
	done := make(chan struct{})
	go func() { orch.Shutdown(); close(done) }()
	<-orch.stopCh
	close(release)
	<-done
	if n := scans.Load(); n != 1 {
		t.Fatalf("%d scans ran, want only the one that ran before Shutdown", n)
	}
}

// TestClaimOrder uses enough rows that a random order cannot pass by luck.
func TestClaimOrder(t *testing.T) {
	sqlite, err := OpenStore("file:" + filepath.ToSlash(filepath.Join(t.TempDir(), "order.db")))
	if err != nil {
		t.Fatal(err)
	}
	defer sqlite.Close()
	for name, store := range map[string]Store{"memory": NewMemoryStore(), "sqlite": sqlite} {
		t.Run(name, func(t *testing.T) {
			ctx, now := context.Background(), time.Now()
			put := func(age time.Duration) string {
				sub := api.Submission{SchemaVersion: api.SchemaVersionV1, ID: api.NewID("submission"), Status: api.SubmissionAccepted,
					AcceptedAt: now.Add(-age).UTC(), Artifact: api.ArtifactInput{PURL: "pkg:npm/a@1.0.0"}}
				if err := store.PutSubmission(ctx, sub); err != nil {
					t.Fatal(err)
				}
				return sub.ID
			}
			claim := func() string {
				sub, ok, err := store.ClaimNextSubmission(ctx, now, time.Minute, 3, nil)
				if err != nil || !ok {
					t.Fatalf("claim: ok=%v err=%v", ok, err)
				}
				return sub.ID
			}
			// The oldest row, but it already had one attempt.
			retry := put(time.Hour)
			if claim() != retry {
				t.Fatal("expected the only row")
			}
			if err := store.ReleaseLease(ctx, retry, 1); err != nil {
				t.Fatal(err)
			}
			want := make([]string, 10)
			for i := range want {
				want[i] = put(time.Duration(10-i) * time.Second)
			}
			want = append(want, retry)
			got := make([]string, len(want))
			for i := range got {
				got[i] = claim()
			}
			if !slices.Equal(got, want) {
				t.Fatalf("claimed %v, want oldest first and the retry last: %v", got, want)
			}
		})
	}
}

func TestPolicySelectsProviders(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/query" {
			_, _ = w.Write([]byte(`{}`))
			return
		}
		_, _ = w.Write([]byte(`[{"coordinates":"pkg:npm/lodash@4.17.20","vulnerabilities":[]}]`))
	}))
	defer upstream.Close()

	// reason is why the provider that did not run was left out.
	for _, tc := range []struct{ name, capability, providers, ran, left, reason string }{
		{"allowlist", "vulnerabilities", "allowlist: [ossindex]", "ossindex", "osv", "excluded_by_policy_allowlist"},
		{"denylist", "vulnerabilities", "denylist: [ossindex]", "osv", "ossindex", "excluded_by_policy_denylist"},
		{"capability", "threats", "requested: [osv]", "osv", "ossindex", "capability_not_supported"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			body := fmt.Sprintf("schemaVersion: \"1\"\nid: select\nname: Select\nversion: 1.0.0\ncapabilities: [%[1]s]\n"+
				"violations:\n  any:\n    description: Any finding\n    when: %[1]s.findings.size() > 0\n"+
				"evaluationDeadline: 30s\nproviders:\n  %[2]s\n", tc.capability, tc.providers)
			if err := os.WriteFile(filepath.Join(dir, "select.yaml"), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg := config.Default()
			cfg.Gateway.PoliciesDir = dir
			store := NewMemoryStore()
			orch := newOrchestrator(cfg, store, func(o *Orchestrator) {
				o.adapters = []adapter.ProviderAdapter{
					osv.NewAdapter(osv.Config{BaseURL: upstream.URL}, upstream.Client()),
					ossindex.NewAdapter(ossindex.Config{BaseURL: upstream.URL, Token: "t"}, upstream.Client()),
				}
			})
			defer orch.Shutdown()
			sub, err := orch.SubmitWithPolicy(context.Background(), api.ArtifactInput{PURL: "pkg:npm/lodash@4.17.20"}, nil, "select")
			if err != nil {
				t.Fatal(err)
			}
			got := waitForStatus(t, store, sub.ID, api.SubmissionCompleted)
			if len(got.Reports) != 1 || got.Reports[0].Provider != tc.ran || len(got.AggregateReport.ProviderRuns) != 1 {
				t.Fatalf("expected only %s to run, got %+v", tc.ran, got.Reports)
			}
			for _, sel := range got.AggregateReport.Providers {
				if sel.Slug == tc.ran && !sel.Selected {
					t.Errorf("%s ran but is not reported as selected", tc.ran)
				}
				if sel.Slug == tc.left && (sel.Selected || !slices.Equal(sel.Reasons, []string{tc.reason})) {
					t.Errorf("%s: selected=%v reasons=%v, want left out for %s", tc.left, sel.Selected, sel.Reasons, tc.reason)
				}
			}
		})
	}
}

// The location goes to the startup log, so it must never hold a secret. The
// addresses are put together here, because secret scanners report a complete
// one with a password, even a made-up one.
func TestDescribeStorage(t *testing.T) {
	const secret = "s3cret"
	postgresURL := func(rest string) string { return "postgres" + "://user:" + secret + "@" + rest }
	for dsn, want := range map[string][2]string{
		"memory": {"memory", ""},
		postgresURL("db.example:5432/scintx?sslpassword=" + secret):              {"postgres", "db.example:5432/scintx"},
		postgresURL("db.example"):                                                {"postgres", "db.example"},
		"host=db.example port=5432 user=u password=" + secret + " dbname=scintx": {"postgres", "db.example:5432/scintx"},
		"file:data/scintx.db?_pragma=busy_timeout(1)&_auth_pass=" + secret:       {"sqlite", "file:data/scintx.db"},
	} {
		driver, location := DescribeStorage(dsn)
		if driver != want[0] || location != want[1] || strings.Contains(location, secret) {
			t.Errorf("DescribeStorage(%q) = %q, %q, want %q", dsn, driver, location, want)
		}
	}
}

// Settled provider runs wait in memory for a retry. They must not stay when
// another gateway ends the submission, because this one is never told.
func TestSettledRunsAreForgotten(t *testing.T) {
	entry := func(o *Orchestrator, id string) bool { _, ok := o.settledRunsOf(id)["osv"]; return ok }

	t.Run("after a retry time with no next attempt", func(t *testing.T) {
		o := &Orchestrator{}
		o.saveSettledRun("old", "osv", adapterRun{})
		o.saveSettledRun("recent", "osv", adapterRun{})
		o.settledRuns["old"].savedAt = time.Now().Add(-settledRunTTL - time.Second)
		o.saveSettledRun("new", "osv", adapterRun{})
		if entry(o, "old") || !entry(o, "recent") || !entry(o, "new") {
			t.Fatalf("kept %v, want recent and new", o.settledRuns)
		}
	})
	t.Run("when the attempts run out", func(t *testing.T) {
		o := &Orchestrator{}
		o.saveSettledRun("s", "osv", adapterRun{})
		o.finalizeExhausted(&api.Submission{ID: "s"})
		if entry(o, "s") {
			t.Fatal("kept the runs of a finished submission")
		}
	})
	t.Run("when the lease is lost", func(t *testing.T) {
		// OSV answers at once. OSS Index hangs, so the scan is still running
		// when the first renewal finds a newer attempt.
		hang := make(chan struct{})
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/query" {
				_, _ = w.Write([]byte(`{}`))
				return
			}
			<-hang
		}))
		defer upstream.Close()
		defer close(hang)
		renewed, answer := make(chan struct{}), make(chan struct{})
		var once sync.Once
		store := faultyStore{Store: NewMemoryStore(), renew: func(context.Context) error {
			once.Do(func() { close(renewed) })
			<-answer
			return ErrStaleAttempt
		}}
		orch := newOrchestrator(config.Default(), store, func(o *Orchestrator) {
			o.adapters = []adapter.ProviderAdapter{
				osv.NewAdapter(osv.Config{BaseURL: upstream.URL}, upstream.Client()),
				ossindex.NewAdapter(ossindex.Config{BaseURL: upstream.URL, Token: "t"}, upstream.Client()),
			}
			o.leaseDuration = 900 * time.Millisecond
			o.pollInterval = time.Hour
		})
		sub := mustSubmit(t, orch, api.ArtifactInput{PURL: "pkg:npm/lodash@4.17.20"})
		<-renewed
		kept := entry(orch, sub.ID)
		close(answer)
		orch.Shutdown() // Waits for the scan to stop.
		if !kept {
			t.Fatal("the OSV run was never kept, so this test shows nothing")
		}
		if entry(orch, sub.ID) {
			t.Fatal("kept the runs of a submission that another worker owns")
		}
	})
}
