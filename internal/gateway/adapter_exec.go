// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package gateway

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/eclipse-scintx/scintx/adapter"
	"github.com/eclipse-scintx/scintx/api"
	"github.com/eclipse-scintx/scintx/internal/blob"
	"github.com/eclipse-scintx/scintx/internal/config"
	"github.com/eclipse-scintx/scintx/internal/policy"
)

// This file wires registered adapter.ProviderAdapter implementations into the
// gateway worker execution loop so claimed submissions are evaluated by
// compatible provider adapters and store their normalized ProviderReport list.

// NewOrchestratorWithAdapters constructs an Orchestrator that evaluates claimed
// submissions against the provided adapter.ProviderAdapter instances. The serve
// command uses it. policies is the loaded catalog; nil means only the built-in
// policy.
func NewOrchestratorWithAdapters(
	cfg *config.Config,
	store Store,
	blobs blob.Store,
	policies *policy.Catalog,
	adapters ...adapter.ProviderAdapter,
) *Orchestrator {
	copied := make([]adapter.ProviderAdapter, 0, len(adapters))
	for _, a := range adapters {
		if a != nil {
			copied = append(copied, a)
		}
	}
	return newOrchestrator(cfg, store, withBlobs(blobs), withPolicies(policies), func(o *Orchestrator) {
		o.adapters = copied
	})
}

// evaluateAdapters selects all registered provider adapters that support the
// submitted artifact's input type and ecosystem, runs them concurrently so
// multi-provider evaluations bound latency by the slowest provider rather than
// the sum of providers, and attaches their normalized ProviderReport outputs to
// sub.Reports in deterministic registration order.
func (o *Orchestrator) evaluateAdapters(ctx context.Context, sub *api.Submission, polDef api.PolicyDefinition) error {
	artIn, inputType := o.prepareAdapterArtifact(sub)
	matched := o.matchAdapters(artIn, inputType, polDef)
	if len(matched) == 0 {
		for _, prov := range o.adapters {
			if supportsArtifact(prov.Descriptor(), artIn, inputType) {
				// No adapter ran and none refused, so there is no report to
				// store. The provider selection says why each was left out.
				return errExcludedByPolicy
			}
		}
		return o.recordUnsupportedInput(sub, artIn, inputType)
	}

	runs := make([]adapterRun, len(matched))
	// Read the runs of earlier attempts before any provider starts. Read inside
	// the loop, a run that just finished could stand in for another adapter with
	// the same slug, which would then never run.
	earlier := o.settledRunsOf(sub.ID)
	var wg sync.WaitGroup
	for i, prov := range matched {
		desc := prov.Descriptor()
		slug := desc.Slug
		reqCaps := matchedCapabilities(desc, polDef)
		if prev, ok := earlier[slug]; ok {
			runs[i] = prev
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			startedAt := time.Now()
			run := runAdapter(ctx, prov, sub.ID, sub.Attempts, artIn, reqCaps)
			run.report.StartedAt = startedAt.UTC()
			run.report.Duration = time.Since(startedAt)
			// Log every adapter failure here. A permanent failure of one
			// adapter does not fail the submission when another adapter
			// answered (see selectAdapterError in adapter_errors.go), so
			// this log line and the errored report are the only places
			// where it shows up.
			if run.err != nil {
				slog.Warn("provider adapter failed", "id", sub.ID, "attempt", sub.Attempts, "provider", slug, "error", run.err)
			}
			if run.settled(ctx) {
				o.saveSettledRun(sub.ID, slug, run)
			}
			runs[i] = run
		}()
	}
	wg.Wait()
	o.settleLateRetries(ctx, *sub, polDef, runs)

	// Always attach all completed and errored ProviderReports to sub.Reports
	// before re-panicking or returning an error so provenance is preserved on
	// every failure and retry path (#98, #117).
	sub.Reports = make([]api.ProviderReport, 0, len(runs))
	errs := make([]error, len(runs))
	for i, run := range runs {
		errs[i] = run.err
		if run.report.Provider != "" {
			sub.Reports = append(sub.Reports, run.report)
		}
	}
	aggErr := selectAdapterError(errs)
	// Re-raise an adapter panic on the worker goroutine when no adapter
	// succeeded (see ExecuteClaimedSubmission). When at least one sibling
	// adapter succeeded, keep its valid report and end as "partial".
	for i, run := range runs {
		if run.panicValue != nil {
			if isPartialResult(aggErr) {
				slog.Error("provider adapter panicked during partial evaluation",
					"id", sub.ID, "attempt", sub.Attempts,
					"provider", matched[i].Descriptor().Slug, "panic", run.panicValue)
				continue
			}
			panic(run.panicValue)
		}
	}
	return aggErr
}

// settleLateRetries gives up on each provider whose Retry-After no longer fits
// before the policy's evaluation deadline. It did fit when the provider
// answered, but slower providers used up time since. Without this, the long wait
// of one provider would also cancel the retry of another. It must run after
// every provider is done.
//
// ctx may end sooner, with this attempt. A retry is a new attempt, so that end
// does not matter here.
func (o *Orchestrator) settleLateRetries(ctx context.Context, sub api.Submission, polDef api.PolicyDefinition, runs []adapterRun) {
	deadline, ok := evaluationDeadline(sub, polDef)
	if !ok {
		return
	}
	untilDeadline, cancel := context.WithDeadline(context.WithoutCancel(ctx), deadline)
	defer cancel()
	for i, run := range runs {
		var ae *adapter.AdapterError
		if !errors.Is(run.err, ErrRetryable) || !errors.As(run.err, &ae) {
			continue
		}
		final := *ae // CapRetryAfter changes its argument.
		run.err = adapter.CapRetryAfter(untilDeadline, &final)
		if final.Retryable {
			continue
		}
		for capName, capRep := range run.report.Capabilities {
			for chkName, chk := range capRep.Checks {
				if chk.Error != nil {
					last := *chk.Error
					last.Retryable = false
					chk.Error = &last
					capRep.Checks[chkName] = chk
				}
			}
			run.report.Capabilities[capName] = capRep
		}
		runs[i] = run
		// The provider asked for no request before then, so keep its answer.
		if run.settled(ctx) {
			o.saveSettledRun(sub.ID, run.report.Provider, run)
		}
	}
}

// declaredCapabilities returns the sorted capabilities in desc that declare at
// least one check (#115).
func declaredCapabilities(desc adapter.AdapterDescriptor) []adapter.Capability {
	caps := make([]adapter.Capability, 0, len(desc.Capabilities))
	for capName, capDesc := range desc.Capabilities {
		if len(capDesc.Checks) > 0 {
			caps = append(caps, capName)
		}
	}
	slices.Sort(caps)
	return caps
}

// supportsArtifact reports whether desc's schema version, declared
// capabilities, and supported inputs cover artIn (#115).
func supportsArtifact(desc adapter.AdapterDescriptor, artIn adapter.ArtifactInput, inputType adapter.ArtifactInputType) bool {
	if desc.SupportedSchemaVersion != "" && desc.SupportedSchemaVersion != api.SchemaVersionV1 {
		return false
	}
	if len(declaredCapabilities(desc)) == 0 {
		return false
	}
	if !slices.Contains(desc.SupportedInputs.Types, inputType) {
		return false
	}
	switch inputType {
	case adapter.InputTypePURL:
		if len(desc.SupportedInputs.Ecosystems) > 0 {
			purlType, err := api.PurlType(artIn.PURL)
			if err != nil || !slices.Contains(desc.SupportedInputs.Ecosystems, adapter.Ecosystem(purlType)) {
				return false
			}
		}
	case adapter.InputTypeDigest:
		if artIn.Digest == nil {
			return false
		}
		if len(desc.SupportedInputs.DigestAlgorithms) > 0 &&
			!slices.Contains(desc.SupportedInputs.DigestAlgorithms, adapter.DigestAlgorithm(artIn.Digest.Algorithm)) {
			return false
		}
	case adapter.InputTypeContent:
		if artIn.ContentMeta == nil {
			return false
		}
		if desc.SupportedInputs.MaxContentBytes > 0 && artIn.ContentMeta.SizeBytes > desc.SupportedInputs.MaxContentBytes {
			return false
		}
	}
	return true
}

// matchedCapabilities intersects desc's declared capabilities with the active
// policy's top-level capabilities (#68, #71).
func matchedCapabilities(desc adapter.AdapterDescriptor, polDef api.PolicyDefinition) []adapter.Capability {
	declared := declaredCapabilities(desc)
	if len(polDef.Capabilities) == 0 {
		return declared
	}
	matched := make([]adapter.Capability, 0, len(declared))
	for _, capName := range declared {
		if slices.Contains(polDef.Capabilities, capName) {
			matched = append(matched, capName)
		}
	}
	return matched
}

// allowedByPolicy reports whether desc matches the policy's capabilities (or
// providers.requested) and passes providers.denylist and providers.allowlist (#68, #71).
func allowedByPolicy(desc adapter.AdapterDescriptor, polDef api.PolicyDefinition) bool {
	if slices.Contains(polDef.Providers.Denylist, desc.Slug) {
		return false
	}
	if len(polDef.Providers.Allowlist) > 0 && !slices.Contains(polDef.Providers.Allowlist, desc.Slug) {
		return false
	}
	if len(polDef.Capabilities) == 0 {
		return true
	}
	return len(matchedCapabilities(desc, polDef)) > 0 || slices.Contains(polDef.Providers.Requested, desc.Slug)
}

// matchAdapters returns the registered adapters whose declared capabilities,
// policy selection rules, and input constraints cover the artifact.
func (o *Orchestrator) matchAdapters(artIn adapter.ArtifactInput, inputType adapter.ArtifactInputType, polDef api.PolicyDefinition) []adapter.ProviderAdapter {
	matched := make([]adapter.ProviderAdapter, 0, len(o.adapters))
	for _, prov := range o.adapters {
		desc := prov.Descriptor()
		if supportsArtifact(desc, artIn, inputType) && allowedByPolicy(desc, polDef) {
			matched = append(matched, prov)
		}
	}
	return matched
}

// recordUnsupportedInput handles an artifact that no registered adapter
// supports. It stores one errored report per registered adapter, so the
// submission says why nothing scanned it, and returns the error that fails
// the submission closed (#97, #98).
func (o *Orchestrator) recordUnsupportedInput(sub *api.Submission, artIn adapter.ArtifactInput, inputType adapter.ArtifactInputType) error {
	unsupportedInput := fmt.Sprintf("%s artifacts", inputType)
	if inputType == adapter.InputTypePURL {
		if purlType, pErr := api.PurlType(artIn.PURL); pErr == nil && purlType != "" {
			unsupportedInput = fmt.Sprintf("PURL ecosystem %q", purlType)
		}
	}
	if inputType == adapter.InputTypeDigest && artIn.Digest != nil {
		for _, prov := range o.adapters {
			desc := prov.Descriptor()
			if slices.Contains(desc.SupportedInputs.Types, adapter.InputTypeDigest) &&
				len(desc.SupportedInputs.DigestAlgorithms) > 0 &&
				!slices.Contains(desc.SupportedInputs.DigestAlgorithms, adapter.DigestAlgorithm(artIn.Digest.Algorithm)) {
				unsupportedInput = fmt.Sprintf("digest algorithm %q", artIn.Digest.Algorithm)
				break
			}
		}
	}
	if inputType == adapter.InputTypeContent && artIn.ContentMeta != nil {
		for _, prov := range o.adapters {
			desc := prov.Descriptor()
			if slices.Contains(desc.SupportedInputs.Types, adapter.InputTypeContent) &&
				desc.SupportedInputs.MaxContentBytes > 0 &&
				artIn.ContentMeta.SizeBytes > desc.SupportedInputs.MaxContentBytes {
				unsupportedInput = fmt.Sprintf("content artifacts of %d bytes", artIn.ContentMeta.SizeBytes)
				break
			}
		}
	}
	unmatchedErr := &adapter.AdapterError{Code: adapter.ErrUnsupportedInput, Message: "adapter does not support " + unsupportedInput}
	sub.Reports = make([]api.ProviderReport, 0, len(o.adapters))
	for _, prov := range o.adapters {
		desc := prov.Descriptor()
		if len(declaredCapabilities(desc)) == 0 {
			continue
		}
		sub.Reports = append(sub.Reports, adapter.NewErroredProviderReport(desc, providerRunID(sub.ID, desc, sub.Attempts), unmatchedErr))
	}
	return &adapter.AdapterError{Code: adapter.ErrUnsupportedInput, Message: "no configured provider adapter supports " + unsupportedInput}
}

// prepareAdapterArtifact returns the artifact for the adapters, with
// OpenContent attached when it has content, alongside its canonical
// adapter.ArtifactInputType.
func (o *Orchestrator) prepareAdapterArtifact(sub *api.Submission) (adapter.ArtifactInput, adapter.ArtifactInputType) {
	art := o.artifactWithOpenContent(*sub)
	switch {
	case art.ContentMeta != nil:
		return art, adapter.InputTypeContent
	case art.Digest != nil:
		return art, adapter.InputTypeDigest
	default:
		return art, adapter.InputTypePURL
	}
}

// settledSubmission holds the settled provider runs of one submission between
// its attempts, so that a retry asks only the providers that failed.
type settledSubmission struct {
	bySlug  map[string]adapterRun
	savedAt time.Time // of the latest run
}

// settledRunTTL is how long settled runs wait for the next attempt. This
// gateway forgets them when it ends the submission, but it is never told when
// another gateway does. The TTL is well above every retry delay. Losing an
// entry too early only repeats a provider call.
const settledRunTTL = time.Hour

// settledRunsOf returns a copy of the settled runs of a submission, by slug.
func (o *Orchestrator) settledRunsOf(submissionID string) map[string]adapterRun {
	o.settledMu.Lock()
	defer o.settledMu.Unlock()
	if settled := o.settledRuns[submissionID]; settled != nil {
		return maps.Clone(settled.bySlug)
	}
	return nil
}

func (o *Orchestrator) saveSettledRun(submissionID, slug string, run adapterRun) {
	o.settledMu.Lock()
	defer o.settledMu.Unlock()
	now := time.Now()
	maps.DeleteFunc(o.settledRuns, func(_ string, s *settledSubmission) bool {
		return now.Sub(s.savedAt) > settledRunTTL
	})
	if o.settledRuns == nil {
		o.settledRuns = make(map[string]*settledSubmission)
	}
	settled := o.settledRuns[submissionID]
	if settled == nil {
		settled = &settledSubmission{bySlug: make(map[string]adapterRun)}
		o.settledRuns[submissionID] = settled
	}
	settled.bySlug[slug] = run
	settled.savedAt = now
}

func (o *Orchestrator) clearSettledRuns(submissionID string) {
	o.settledMu.Lock()
	defer o.settledMu.Unlock()
	delete(o.settledRuns, submissionID)
}
