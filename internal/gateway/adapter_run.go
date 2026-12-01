// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/eclipse-scintx/scintx/adapter"
)

// This file runs one provider adapter for one attempt.

// adapterRun is the result of running one adapter.
type adapterRun struct {
	// report is the adapter's ProviderReport as JSON. It is an errored
	// report when the adapter failed. It is empty only when no report
	// could be encoded at all.
	report json.RawMessage
	// err is nil only when the adapter produced a real report.
	err error
	// panicValue is what the adapter panicked with, or nil.
	panicValue any
}

// settled reports whether this run has a final answer for its provider:
// either a completed report, or a non-retryable failure that was not caused
// by ctx being canceled.
func (r adapterRun) settled(ctx context.Context) bool {
	if len(r.report) == 0 || r.panicValue != nil || errors.Is(r.err, ErrRetryable) {
		return false
	}
	return r.err == nil || ctx.Err() == nil
}

// providerRunID names one run of one adapter for one attempt.
func providerRunID(submissionID string, desc adapter.AdapterDescriptor, attempt int) string {
	return fmt.Sprintf("%s-%s-%d", submissionID, desc.Slug, attempt)
}

// erroredReport returns an errored ProviderReport as JSON, or nil when it
// cannot be encoded.
func erroredReport(desc adapter.AdapterDescriptor, runID string, cause error) json.RawMessage {
	raw, err := json.Marshal(adapter.NewErroredProviderReport(desc, runID, cause))
	if err != nil {
		return nil
	}
	return raw
}

// runAdapter evaluates the artifact with one adapter. Every failure, a
// panic included, still yields an errored report, so the submission always
// shows that this adapter ran and why it failed.
func runAdapter(ctx context.Context, p adapter.ProviderAdapter, submissionID string, attempt int, artIn adapter.ArtifactInput) (run adapterRun) {
	desc := p.Descriptor()
	runID := providerRunID(submissionID, desc, attempt)
	// This runs on a child goroutine, where an escaped panic would end the
	// whole process. Hand the panic value back to the caller instead.
	defer func() {
		if r := recover(); r != nil {
			run = adapterRun{
				report:     erroredReport(desc, runID, nil),
				err:        fmt.Errorf("provider adapter panicked: %v", r),
				panicValue: r,
			}
		}
	}()
	reqCaps := make([]adapter.Capability, 0, len(desc.Capabilities))
	for capName := range desc.Capabilities {
		reqCaps = append(reqCaps, capName)
	}
	slices.Sort(reqCaps)

	res, err := p.Evaluate(ctx, adapter.EvaluationRequest{
		SubmissionID: submissionID, ProviderRunID: runID,
		Artifact: artIn, RequestedCapabilities: reqCaps,
	})
	if err != nil {
		err = adapter.CapRetryAfter(ctx, err)
		report := erroredReport(desc, runID, err)
		var ae *adapter.AdapterError
		if errors.As(err, &ae) && ae.Retryable {
			return adapterRun{report: report, err: fmt.Errorf("%w: %w", ErrRetryable, err)}
		}
		return adapterRun{report: report, err: err}
	}
	// An adapter that returns neither a result nor an error did not scan
	// anything. Count it as failed and record an errored report, so it can
	// never look like the one adapter that succeeded or vanish from reports.
	if res == nil {
		nilErr := errors.New("adapter returned no result")
		return adapterRun{report: erroredReport(desc, runID, nilErr), err: nilErr}
	}
	raw, err := json.Marshal(res.Report)
	if err != nil {
		// Store an errored report as well. Without it this adapter would
		// be missing from a submission that still completes.
		return adapterRun{report: erroredReport(desc, runID, err), err: err}
	}
	return adapterRun{report: raw}
}
