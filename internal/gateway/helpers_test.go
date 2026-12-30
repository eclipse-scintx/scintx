// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package gateway

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/eclipse-scintx/scintx/api"
	"github.com/eclipse-scintx/scintx/internal/policy"
)

// hookFunc is the signature of the test-only execution hook.
type hookFunc = func(ctx context.Context, sub api.Submission) error

// succeedingHook is a hook for a provider that always finishes its work.
// Tests that only need a submission to reach "completed" install it. With
// no hook at all, a submission fails closed (see ErrNoExecutor).
func succeedingHook(context.Context, api.Submission) error { return nil }

// withTestSettings returns an option that fixes the lease duration, the
// per-attempt timeout, and the execution hook before any worker starts.
// A zero duration keeps the default value.
//
// Tests must use this instead of assigning orch.leaseDuration or
// orch.execHook after construction. The workers are already running by then,
// so a late assignment is a data race (go test -race fails on it).
func withTestSettings(lease, maxExec time.Duration, hook hookFunc) orchestratorOption {
	return func(o *Orchestrator) {
		if lease > 0 {
			o.leaseDuration = lease
		}
		if maxExec > 0 {
			o.maxExecutionDuration = maxExec
		}
		o.execHook = hook
	}
}

// loadPolicies loads the policy files in dir, as the serve command does.
func loadPolicies(t *testing.T, dir string) *policy.Catalog {
	t.Helper()
	cat, err := policy.LoadCatalog(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	return cat
}

// withRetryBackoff returns an option that sets the base retry delay. Tests
// use a few milliseconds so they do not wait out the 5 second default.
func withRetryBackoff(d time.Duration) orchestratorOption {
	return func(o *Orchestrator) { o.retryBackoff = d }
}

// testWaitTimeout is how long a test waits for the gateway to reach a state
// before it fails.
const testWaitTimeout = 5 * time.Second

// eventually polls cond until it is true, and fails the test with failMsg()
// when testWaitTimeout runs out. failMsg is a function, so the message can
// show the last state the test saw.
func eventually(t *testing.T, cond func() bool, failMsg func() string) {
	t.Helper()
	deadline := time.Now().Add(testWaitTimeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal(failMsg())
		}
		time.Sleep(time.Millisecond)
	}
}

// waitForStatus polls the store until the submission reaches want.
// orch.Wait cannot be used for this when a retry backoff is involved: a
// submission that is waiting out its backoff is not claimable, so Wait
// returns before the retry runs.
func waitForStatus(t *testing.T, store Store, id string, want api.SubmissionStatus) api.Submission {
	t.Helper()
	var (
		got api.Submission
		err error
	)
	eventually(t, func() bool {
		got, _, err = store.GetSubmission(context.Background(), id)
		return err == nil && got.Status == want
	}, func() string {
		return fmt.Sprintf("submission %s did not reach %q in time: last=%+v err=%v", id, want, got, err)
	})
	return got
}

// hangingHook returns a hook that blocks until its context is canceled, like
// a scan that never finishes by itself. started is closed when the hook runs
// for the first time.
func hangingHook() (hook hookFunc, started <-chan struct{}) {
	running := make(chan struct{})
	var once sync.Once
	return func(execCtx context.Context, _ api.Submission) error {
		once.Do(func() { close(running) })
		<-execCtx.Done()
		return execCtx.Err()
	}, running
}

// interruptingShutdownTimeout is far shorter than a hanging hook runs, so a
// shutdown with this timeout always gives up waiting.
const interruptingShutdownTimeout = time.Millisecond

// shutdownMidScan shuts the gateway down while a hook is still running. The
// shutdown context runs out before the hook returns. The gateway then
// cancels the worker context, which interrupts the hook.
func shutdownMidScan(orch *Orchestrator) {
	ctx, cancel := context.WithTimeout(context.Background(), interruptingShutdownTimeout)
	defer cancel()
	orch.ShutdownWithContext(ctx)
}

// step runs one part of a test as a subtest. It is for parts that build on
// each other: after one part fails, the rest is skipped.
func step(t *testing.T, name string, part func(t *testing.T)) {
	t.Helper()
	if !t.Failed() {
		t.Run(name, part)
	}
}

// withPollInterval makes idle workers look for work more often, so that the
// test does not wait long for an expired lease to be noticed.
func withPollInterval(d time.Duration) orchestratorOption {
	return func(o *Orchestrator) { o.pollInterval = d }
}
