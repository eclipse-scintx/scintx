// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package gateway

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/eclipse-scintx/scintx/adapter"
	"github.com/eclipse-scintx/scintx/api"
	"github.com/eclipse-scintx/scintx/internal/blob"
	"github.com/eclipse-scintx/scintx/internal/config"
	"github.com/eclipse-scintx/scintx/internal/policy"
)

// Orchestrator accepts validated artifact submissions and runs a concurrent
// pool of lease-based worker goroutines. Running multiple workers in parallel
// prevents multi-minute local binary analyses from head-of-line blocking fast
// remote HTTP adapter lookups.
type Orchestrator struct {
	cfg                  *config.Config
	store                Store
	workers              int
	leaseDuration        time.Duration
	maxAttempts          int
	maxExecutionDuration time.Duration
	pollInterval         time.Duration
	// retryBackoff is the wait before the first retry after ErrRetryable.
	// Later retries double it (see retryDelay in execution.go).
	retryBackoff time.Duration
	// execHook runs one claimed submission. It must return nil only when the
	// work really finished, and an error in every other case (including when
	// its context is canceled). A nil hook and empty adapters slice means no
	// provider adapters are wired in yet, so every submission fails closed.
	execHook func(ctx context.Context, sub api.Submission) error
	adapters []adapter.ProviderAdapter
	policies *policy.Catalog
	// blobs holds the bytes of uploaded content until its submission is
	// finished (see content.go). Nil means content uploads are disabled.
	blobs          blob.Store
	sweepInterval  time.Duration
	orphanGrace    time.Duration
	staleUploadAge time.Duration

	workerCtx       context.Context
	cancelWorker    context.CancelFunc
	wakeCh          chan struct{}
	idleNotify      chan struct{}
	stopCh          chan struct{}
	stopOnce        sync.Once
	wg              sync.WaitGroup
	inFlight        atomic.Int32
	lastClaimErrLog atomic.Int64
	settledMu       sync.Mutex
	settledRuns     map[string]*settledSubmission
}

// HasExecutor reports whether an execution hook or provider adapter is installed.
func (o *Orchestrator) HasExecutor() bool { return o.execHook != nil || len(o.adapters) > 0 }

// orchestratorOption adjusts an Orchestrator before its workers start.
// Tests use it to shorten leases or install an execution hook.
type orchestratorOption func(*Orchestrator)

// withPolicies sets the policies that submissions are judged by. Without it the
// gateway knows only the built-in policy. The orchestrator never reads policy
// files itself, so a file it cannot load is an error of the caller and never a
// silent switch to other rules.
func withPolicies(cat *policy.Catalog) orchestratorOption {
	return func(o *Orchestrator) { o.policies = cat }
}

// NewOrchestrator constructs a gateway orchestrator and starts its concurrent
// background worker pool. It knows only the built-in policy.
func NewOrchestrator(cfg *config.Config, store Store) *Orchestrator {
	return newOrchestrator(cfg, store)
}

// NewOrchestratorWithBlobs is NewOrchestrator plus a blob store, which turns
// on content uploads.
func NewOrchestratorWithBlobs(cfg *config.Config, store Store, blobs blob.Store) *Orchestrator {
	return newOrchestrator(cfg, store, withBlobs(blobs))
}

// ExecFunc runs one claimed submission. It is what a provider adapter
// plugs in. It must return nil only when the work really finished.
type ExecFunc = func(ctx context.Context, sub api.Submission) error

// NewOrchestratorWithExecutor is NewOrchestratorWithBlobs plus an execution
// hook. blobs may be nil, which turns content uploads off.
//
// Without a hook, every submission fails closed (see ErrNoExecutor). So this
// is the constructor that tests in other packages use to get a submission
// to "completed". The hook is passed in here, and not set later, because the
// workers read it without a lock once they start.
func NewOrchestratorWithExecutor(cfg *config.Config, store Store, blobs blob.Store, hook ExecFunc) *Orchestrator {
	return newOrchestrator(cfg, store, withBlobs(blobs), func(o *Orchestrator) { o.execHook = hook })
}

// newOrchestrator builds the orchestrator, applies opts, and only then starts
// the workers. Settings must never change after the workers start: the
// workers read them without a lock, so a later write is a data race.
func newOrchestrator(cfg *config.Config, store Store, opts ...orchestratorOption) *Orchestrator {
	if cfg == nil {
		cfg = config.Default()
	}
	workers := cfg.Gateway.Workers
	if workers <= 0 {
		workers = config.DefaultWorkers()
	}
	workerCtx, cancelWorker := context.WithCancel(context.Background())
	uploadTimeout := cfg.Gateway.UploadReadTimeout()
	o := &Orchestrator{
		cfg:                  cfg,
		store:                store,
		workers:              workers,
		leaseDuration:        DefaultLeaseDuration,
		maxAttempts:          DefaultMaxAttempts,
		maxExecutionDuration: max(DefaultMaxExecutionDuration, uploadTimeout),
		pollInterval:         defaultPollInterval,
		retryBackoff:         DefaultRetryBackoff,
		policies:             policy.DefaultCatalog(),
		sweepInterval:        defaultSweepInterval,
		orphanGrace:          defaultOrphanGrace,
		staleUploadAge:       staleUploadMultiplier * uploadTimeout,
		workerCtx:            workerCtx,
		cancelWorker:         cancelWorker,
		wakeCh:               make(chan struct{}, workers),
		idleNotify:           make(chan struct{}, 1),
		stopCh:               make(chan struct{}),
	}
	for _, opt := range opts {
		opt(o)
	}
	for i := 0; i < workers; i++ {
		o.wg.Add(1)
		go o.workerLoop()
	}
	// One poll timer for all workers (see pollLoop in worker.go).
	o.wg.Add(1)
	go o.pollLoop()
	// The sweeper is counted in wg like a worker, so Shutdown waits for it.
	if o.blobs != nil {
		o.wg.Add(1)
		go o.sweepLoop()
	}
	o.signalWake()
	return o
}

// Submit and SubmitWithContent are in submit.go.

// DrainUntilIdle claims and executes all claimable submissions and waits for
// all concurrent in-flight worker executions to finish.
//
// DrainUntilIdle and Wait are helpers for tests and benchmarks. The server
// never calls them. They stay exported because tests in other packages
// (internal/server and test/e2e) need them. Note that a submission waiting
// out a retry backoff is not claimable yet, so these return before it runs.
func (o *Orchestrator) DrainUntilIdle(ctx context.Context) {
	for {
		for o.claimAndExecuteOne(ctx, false) {
		}
		for o.inFlight.Load() > 0 {
			select {
			case <-ctx.Done():
				return
			case <-o.idleNotify:
			case <-time.After(2 * time.Millisecond):
			}
		}
		if !o.claimAndExecuteOne(ctx, false) && o.inFlight.Load() == 0 {
			return
		}
	}
}

// Wait drains all claimable submissions and waits for all concurrent workers to finish.
func (o *Orchestrator) Wait() { o.DrainUntilIdle(context.Background()) }

// Shutdown stops claiming new submissions and waits for active executions to finish.
func (o *Orchestrator) Shutdown() { o.ShutdownWithContext(context.Background()) }

// ShutdownWithContext closes stopCh first so no new submissions are claimed,
// then waits for any in-flight workers up to the ctx deadline.
func (o *Orchestrator) ShutdownWithContext(ctx context.Context) {
	o.stopOnce.Do(func() { close(o.stopCh) })
	done := make(chan struct{})
	go func() {
		o.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		o.cancelWorker()
	case <-ctx.Done():
		o.cancelWorker()
		<-done
	}
}
