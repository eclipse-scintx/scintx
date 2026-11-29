// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"sync"

	"github.com/eclipse-scintx/scintx/adapter"
	"github.com/eclipse-scintx/scintx/api"
	"github.com/eclipse-scintx/scintx/internal/blob"
	"github.com/eclipse-scintx/scintx/internal/config"
)

// This file wires registered adapter.ProviderAdapter implementations into the
// gateway worker execution loop so claimed submissions are evaluated by
// compatible provider adapters and store their normalized ProviderReport list.

// NewOrchestratorWithAdapters constructs an Orchestrator that evaluates claimed
// submissions against the provided adapter.ProviderAdapter instances.
func NewOrchestratorWithAdapters(
	cfg *config.Config,
	store Store,
	blobs blob.Store,
	adapters ...adapter.ProviderAdapter,
) *Orchestrator {
	copied := make([]adapter.ProviderAdapter, 0, len(adapters))
	for _, a := range adapters {
		if a != nil {
			copied = append(copied, a)
		}
	}
	return newOrchestrator(cfg, store, withBlobs(blobs), func(o *Orchestrator) {
		o.adapters = copied
	})
}

// evaluateAdapters selects all registered provider adapters that support the
// submitted artifact's input type and ecosystem, runs them concurrently so
// multi-provider evaluations bound latency by the slowest provider rather than
// the sum of providers, and attaches their normalized ProviderReport outputs to
// sub.Reports in deterministic registration order.
func (o *Orchestrator) evaluateAdapters(ctx context.Context, sub *api.Submission) error {
	artIn, inputType := o.prepareAdapterArtifact(sub)
	matched := o.matchAdapters(artIn, inputType)
	if len(matched) == 0 {
		return o.recordUnsupportedInput(sub, artIn, inputType)
	}

	runs := make([]adapterRun, len(matched))
	var wg sync.WaitGroup
	wg.Add(len(matched))
	for i, prov := range matched {
		go func() {
			defer wg.Done()
			runs[i] = runAdapter(ctx, prov, sub.ID, sub.Attempts, artIn)
		}()
	}
	wg.Wait()

	// Always attach all completed and errored ProviderReports to sub.Reports
	// before re-panicking or returning an error so provenance is preserved on
	// every failure and retry path (#98).
	sub.Reports = make([]json.RawMessage, 0, len(runs))
	for _, run := range runs {
		if len(run.report) > 0 {
			sub.Reports = append(sub.Reports, run.report)
		}
	}
	// Log every adapter failure here. A permanent failure of one adapter
	// does not fail the submission when another adapter answered (see
	// selectAdapterError in adapter_errors.go), so this log line and the
	// errored report are the only places where it shows up.
	errs := make([]error, len(runs))
	for i, run := range runs {
		errs[i] = run.err
		if run.err != nil {
			slog.Warn("provider adapter failed", "id", sub.ID, "attempt", sub.Attempts, "provider", matched[i].Descriptor().Slug, "error", run.err)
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

// matchAdapters returns the registered adapters that support the artifact's
// input type, ecosystem (for a PURL), and size limit (for uploaded content).
// Registration order is kept.
func (o *Orchestrator) matchAdapters(artIn adapter.ArtifactInput, inputType adapter.ArtifactInputType) []adapter.ProviderAdapter {
	matched := make([]adapter.ProviderAdapter, 0, len(o.adapters))
	for _, prov := range o.adapters {
		desc := prov.Descriptor()
		if !slices.Contains(desc.SupportedInputs.Types, inputType) {
			continue
		}
		if inputType == adapter.InputTypePURL && len(desc.SupportedInputs.Ecosystems) > 0 {
			if purlType, pErr := api.PurlType(artIn.PURL); pErr != nil || !slices.Contains(desc.SupportedInputs.Ecosystems, adapter.Ecosystem(purlType)) {
				continue
			}
		}
		if inputType == adapter.InputTypeContent && desc.SupportedInputs.MaxContentBytes > 0 {
			if artIn.ContentMeta == nil || artIn.ContentMeta.SizeBytes > desc.SupportedInputs.MaxContentBytes {
				continue
			}
		}
		matched = append(matched, prov)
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
	sub.Reports = make([]json.RawMessage, 0, len(o.adapters))
	for _, prov := range o.adapters {
		desc := prov.Descriptor()
		if raw := erroredReport(desc, providerRunID(sub.ID, desc, sub.Attempts), unmatchedErr); raw != nil {
			sub.Reports = append(sub.Reports, raw)
		}
	}
	return fmt.Errorf("no configured provider adapter supports %s", unsupportedInput)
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
