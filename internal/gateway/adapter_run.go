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
	"github.com/eclipse-scintx/scintx/api"
)

// This file runs one provider adapter for one attempt.

// adapterRun is the result of running one adapter.
type adapterRun struct {
	// report is the adapter's normalized ProviderReport. It is an errored
	// report when the adapter failed.
	report api.ProviderReport
	// err is nil only when the adapter produced a real report.
	err error
	// panicValue is what the adapter panicked with, or nil.
	panicValue any
}

// settled reports whether this run has a final answer for its provider:
// either a completed report, or a non-retryable failure that was not caused
// by ctx being canceled.
func (r adapterRun) settled(ctx context.Context) bool {
	if r.report.Provider == "" || r.panicValue != nil || errors.Is(r.err, ErrRetryable) {
		return false
	}
	return r.err == nil || ctx.Err() == nil
}

// providerRunID names one run of one adapter for one attempt.
func providerRunID(submissionID string, desc adapter.AdapterDescriptor, attempt int) string {
	return fmt.Sprintf("%s-%s-%d", submissionID, desc.Slug, attempt)
}

// withProvenance ensures a completed ProviderReport carries the descriptor's
// provenance fields, every declared capability/check outcome, and non-nil
// Findings slices (#115, #117).
func withProvenance(rep api.ProviderReport, desc adapter.AdapterDescriptor, runID string, reqCaps []adapter.Capability) api.ProviderReport {
	if rep.SchemaVersion == "" {
		rep.SchemaVersion = api.SchemaVersionV1
	}
	if rep.ProviderRunID == "" {
		rep.ProviderRunID = runID
	}
	if rep.ID == "" {
		rep.ID = adapter.NewProviderReportID(desc.Slug, rep.ProviderRunID)
	}
	if rep.Provider == "" {
		rep.Provider = desc.Slug
	}
	if rep.AdapterVersion == "" {
		rep.AdapterVersion = desc.AdapterVersion
	}
	for capName, capDesc := range desc.Capabilities {
		if len(capDesc.Checks) == 0 {
			continue
		}
		if len(reqCaps) > 0 && !slices.Contains(reqCaps, capName) {
			continue
		}
		capRep, ok := rep.Capabilities[capName]
		if !ok {
			checks := make(map[api.Check]api.CheckReport, len(capDesc.Checks))
			for _, chk := range capDesc.Checks {
				checks[chk] = api.CheckReport{
					Status:   api.CheckStatusNotEvaluated,
					Findings: []api.Finding{},
				}
			}
			rep.Capabilities[capName] = api.CapabilityReport{
				Status: api.CapabilityStatusUndetermined,
				Checks: checks,
			}
			continue
		}
		if capRep.Checks == nil {
			capRep.Checks = make(map[api.Check]api.CheckReport, len(capDesc.Checks))
		}
		missingCheck := false
		for _, chk := range capDesc.Checks {
			if _, exists := capRep.Checks[chk]; !exists {
				capRep.Checks[chk] = api.CheckReport{
					Status:   api.CheckStatusNotEvaluated,
					Findings: []api.Finding{},
				}
				missingCheck = true
			}
		}
		if missingCheck && capRep.Status == api.CapabilityStatusCompleted {
			capRep.Status = api.CapabilityStatusPartial
		}
		rep.Capabilities[capName] = capRep
	}
	for capName, capRep := range rep.Capabilities {
		for chkName, chkRep := range capRep.Checks {
			if chkRep.Findings == nil {
				chkRep.Findings = []api.Finding{}
				capRep.Checks[chkName] = chkRep
			}
		}
		rep.Capabilities[capName] = capRep
	}
	return rep
}

// runAdapter evaluates the artifact with one adapter. Every failure, a
// panic included, still yields an errored report, so the submission always
// shows that this adapter ran and why it failed.
func runAdapter(ctx context.Context, p adapter.ProviderAdapter, submissionID string, attempt int, artIn adapter.ArtifactInput, reqCaps []adapter.Capability) (run adapterRun) {
	desc := p.Descriptor()
	runID := providerRunID(submissionID, desc, attempt)
	// This runs on a child goroutine, where an escaped panic would end the
	// whole process. Hand the panic value back to the caller instead.
	defer func() {
		if r := recover(); r != nil {
			run = adapterRun{
				report:     adapter.NewErroredProviderReport(desc, runID, nil),
				err:        fmt.Errorf("provider adapter panicked: %v", r),
				panicValue: r,
			}
		}
	}()
	if len(reqCaps) == 0 {
		reqCaps = declaredCapabilities(desc)
	}

	res, err := p.Evaluate(ctx, adapter.EvaluationRequest{
		SubmissionID: submissionID, ProviderRunID: runID,
		Artifact: artIn, RequestedCapabilities: reqCaps,
	})
	if err != nil {
		err = adapter.CapRetryAfter(ctx, err)
		report := adapter.NewErroredProviderReport(desc, runID, err)
		var ae *adapter.AdapterError
		if errors.As(err, &ae) && ae.Retryable {
			return adapterRun{report: report, err: fmt.Errorf("%w: %w", ErrRetryable, err)}
		}
		return adapterRun{report: report, err: err}
	}
	// An adapter that returns neither a result nor an error, or a report
	// with no capability outcomes, did not scan anything. Count it as failed
	// and record an errored report, so it can never look like the one adapter
	// that succeeded or vanish from reports.
	if res == nil || len(res.Report.Capabilities) == 0 {
		nilErr := errors.New("adapter returned no result")
		return adapterRun{report: adapter.NewErroredProviderReport(desc, runID, nilErr), err: nilErr}
	}
	report := withProvenance(res.Report, desc, runID, reqCaps)
	if _, err := json.Marshal(report); err != nil {
		// Store an errored report as well. Without it this adapter would
		// be missing from a submission that still completes.
		return adapterRun{report: adapter.NewErroredProviderReport(desc, runID, err), err: err}
	}
	return adapterRun{report: report}
}
