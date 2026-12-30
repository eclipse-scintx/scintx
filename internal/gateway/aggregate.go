// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package gateway

import (
	"maps"
	"slices"
	"time"

	"github.com/eclipse-scintx/scintx/adapter"
	"github.com/eclipse-scintx/scintx/api"
)

// finalizeTerminalReports builds the AggregateReport, PolicyReport, and
// top-level summary fields on sub before it is persisted in a terminal state (#68, #75).
func (o *Orchestrator) finalizeTerminalReports(sub *api.Submission) {
	pol, ok := o.policyFor(*sub)
	if !ok {
		o.finalizeWithoutPolicy(sub)
		return
	}
	polDef := pol.Definition()
	if sub.Policy == nil {
		sub.Policy = &api.PolicyReportRef{ID: polDef.ID, Version: polDef.Version}
	}
	sub.AggregateReport = o.buildAggregateReport(*sub, polDef)
	sub.PolicyReport = pol.Evaluate(*sub)
	copyReportSummary(sub)
}

// finalizeWithoutPolicy builds the reports of a submission whose policy is no
// longer loaded. They name that policy, but its rules and capabilities are
// unknown, so no provider was selected and no rule was evaluated.
func (o *Orchestrator) finalizeWithoutPolicy(sub *api.Submission) {
	sub.AggregateReport = o.buildAggregateReport(*sub, api.PolicyDefinition{
		ID: sub.Policy.ID, Version: sub.Policy.Version, Capabilities: []api.Capability{},
	})
	sub.AggregateReport.Providers = []api.ProviderSelection{}
	sub.PolicyReport = &api.PolicyReport{
		SchemaVersion:     api.SchemaVersionV1,
		ID:                "policy-report-" + sub.ID,
		SubmissionID:      sub.ID,
		AggregateReportID: sub.AggregateReport.ID,
		Policy:            *sub.Policy,
		Artifact:          sub.Artifact,
		EvaluationStatus:  api.EvaluationFailed,
		EvidenceStatus:    api.EvidenceUnavailable,
		PolicyVerdict:     api.VerdictUndetermined,
		Violations:        []api.TriggeredRule{},
		Annotations:       []api.TriggeredRule{},
	}
	copyReportSummary(sub)
}

// copyReportSummary sets the top-level summary fields from the two reports.
func copyReportSummary(sub *api.Submission) {
	sub.ProviderSummary = summarizeRuns(sub.AggregateReport.ProviderRuns)
	sub.EvidenceStatus = sub.PolicyReport.EvidenceStatus
	sub.PolicyVerdict = sub.PolicyReport.PolicyVerdict
}

// finalizeExhausted completes a submission that fails at claim time because no
// attempt is left. No attempt left a report, so nothing counts as scanned.
func (o *Orchestrator) finalizeExhausted(sub *api.Submission) {
	o.clearSettledRuns(sub.ID)
	o.finalizeTerminalReports(sub)
}

// gatewayInfo identifies this gateway in the reports it writes.
func (o *Orchestrator) gatewayInfo() api.GatewayInfo {
	var instanceID, version, revision string
	if o.cfg != nil {
		instanceID = o.cfg.Gateway.InstanceID
		version = o.cfg.Gateway.Version
		revision = o.cfg.Revision
	}
	if instanceID == "" {
		instanceID = "gateway-001"
	}
	if version == "" {
		version = "0.1.0"
	}
	if revision == "" {
		revision = "default"
	}
	return api.GatewayInfo{
		InstanceID: instanceID,
		Version:    version,
		Configuration: api.GatewayConfigRef{
			Revision:    revision,
			SnapshotRef: "config-snapshot-" + revision,
		},
	}
}

func (o *Orchestrator) buildAggregateReport(sub api.Submission, polDef api.PolicyDefinition) *api.AggregateReport {
	artIn, inputType := o.prepareAdapterArtifact(&sub)
	artIn.OpenContent = nil

	reportBySlug := make(map[string]api.ProviderReport, len(sub.Reports))
	for _, rep := range sub.Reports {
		reportBySlug[rep.Provider] = rep
	}

	registered := make(map[string]bool, len(o.adapters))
	selections := make([]api.ProviderSelection, 0, len(o.adapters))
	runs := make([]api.ProviderRun, 0, len(sub.Reports))

	for _, prov := range o.adapters {
		desc := prov.Descriptor()
		registered[desc.Slug] = true
		sel := buildProviderSelection(desc, artIn, inputType, polDef)
		if rep, hasRep := reportBySlug[desc.Slug]; hasRep && sel.Selected {
			sel.ProviderRunID = rep.ProviderRunID
			runs = append(runs, buildProviderRun(rep))
		}
		selections = append(selections, sel)
	}

	seenUnregistered := make(map[string]bool)
	for _, slug := range append(append([]string{}, polDef.Providers.Requested...), polDef.Providers.Allowlist...) {
		if registered[slug] || seenUnregistered[slug] {
			continue
		}
		seenUnregistered[slug] = true
		selections = append(selections, api.ProviderSelection{
			Slug:                slug,
			AdapterVersion:      "unknown",
			Available:           false,
			Eligible:            false,
			Selected:            false,
			MatchedCapabilities: []api.Capability{},
			Reasons:             []string{"provider_not_registered"},
		})
	}

	deadline := polDef.ParsedDeadline
	if deadline <= 0 {
		deadline = o.executionLimit(polDef) // The policy is not loaded.
	}

	reports := sub.Reports
	if reports == nil {
		reports = []api.ProviderReport{}
	}

	return &api.AggregateReport{
		SchemaVersion: api.SchemaVersionV1,
		ID:            "aggregate-" + sub.ID,
		Submission: api.SubmissionRef{
			ID:         sub.ID,
			AcceptedAt: sub.AcceptedAt,
		},
		Artifact: sub.Artifact,
		Gateway:  o.gatewayInfo(),
		Policy: api.PolicySummary{
			ID:                   polDef.ID,
			Version:              polDef.Version,
			Capabilities:         polDef.Capabilities,
			EvaluationDeadlineMs: deadline.Milliseconds(),
		},
		Providers:       selections,
		ProviderRuns:    runs,
		ProviderReports: reports,
	}
}

func buildProviderSelection(
	desc adapter.AdapterDescriptor,
	artIn adapter.ArtifactInput,
	inputType adapter.ArtifactInputType,
	polDef api.PolicyDefinition,
) api.ProviderSelection {
	sel := api.ProviderSelection{
		Slug:                desc.Slug,
		AdapterVersion:      desc.AdapterVersion,
		MatchedCapabilities: []api.Capability{},
		Reasons:             []string{},
	}
	if desc.SupportedSchemaVersion != "" && desc.SupportedSchemaVersion != api.SchemaVersionV1 {
		sel.Reasons = []string{"incompatible_adapter_schema"}
		return sel
	}
	if len(declaredCapabilities(desc)) == 0 {
		sel.Reasons = []string{"capability_not_supported"}
		return sel
	}
	sel.Available = true

	matched := matchedCapabilities(desc, polDef)
	sel.MatchedCapabilities = matched
	if len(polDef.Capabilities) > 0 && len(matched) == 0 && !slices.Contains(polDef.Providers.Requested, desc.Slug) {
		sel.Reasons = []string{"capability_not_supported"}
		return sel
	}

	if !supportsArtifact(desc, artIn, inputType) {
		sel.Reasons = []string{inputMismatchReason(desc, artIn, inputType)}
		return sel
	}
	sel.Eligible = true

	if slices.Contains(polDef.Providers.Denylist, desc.Slug) {
		sel.Reasons = []string{"excluded_by_policy_denylist"}
		return sel
	}
	if len(polDef.Providers.Allowlist) > 0 && !slices.Contains(polDef.Providers.Allowlist, desc.Slug) {
		sel.Reasons = []string{"excluded_by_policy_allowlist"}
		return sel
	}
	sel.Selected = true
	return sel
}

func inputMismatchReason(desc adapter.AdapterDescriptor, artIn adapter.ArtifactInput, inputType adapter.ArtifactInputType) string {
	if !slices.Contains(desc.SupportedInputs.Types, inputType) {
		return "unsupported_artifact_input"
	}
	switch inputType {
	case adapter.InputTypePURL:
		return "unsupported_ecosystem"
	case adapter.InputTypeDigest:
		return "unsupported_digest_algorithm"
	case adapter.InputTypeContent:
		if artIn.ContentMeta != nil && desc.SupportedInputs.MaxContentBytes > 0 && artIn.ContentMeta.SizeBytes > desc.SupportedInputs.MaxContentBytes {
			return "artifact_size_exceeded"
		}
	}
	return "unsupported_artifact_input"
}

func buildProviderRun(rep api.ProviderReport) api.ProviderRun {
	var (
		hasEvaluated    bool
		hasErrored      bool
		allCapCompleted = len(rep.Capabilities) > 0
		firstErr        *api.AdapterError
	)
	for _, capName := range slices.Sorted(maps.Keys(rep.Capabilities)) {
		capRep := rep.Capabilities[capName]
		if capRep.Status != api.CapabilityStatusCompleted {
			allCapCompleted = false
		}
		for _, chkName := range slices.Sorted(maps.Keys(capRep.Checks)) {
			chk := capRep.Checks[chkName]
			switch chk.Status {
			case api.CheckStatusEvaluated:
				hasEvaluated = true
			case api.CheckStatusErrored:
				hasErrored = true
				if firstErr == nil && chk.Error != nil {
					errCopy := *chk.Error
					firstErr = &errCopy
				}
			}
		}
	}
	status := api.CapabilityStatusUndetermined
	switch {
	case allCapCompleted:
		status = api.CapabilityStatusCompleted
	case hasEvaluated && hasErrored:
		status = api.CapabilityStatusPartial
	case hasErrored:
		status = api.CapabilityStatusErrored
	case hasEvaluated:
		status = api.CapabilityStatusPartial
	}
	var reportID *string
	if status == api.CapabilityStatusCompleted || status == api.CapabilityStatusPartial {
		id := rep.ID
		reportID = &id
	}
	// Whole milliseconds, so completedAt - startedAt equals durationMs.
	duration := rep.Duration.Truncate(time.Millisecond)
	end := rep.StartedAt.Add(duration)
	return api.ProviderRun{
		ID:          rep.ProviderRunID,
		Provider:    rep.Provider,
		Status:      status,
		StartedAt:   rep.StartedAt,
		CompletedAt: &end,
		DurationMs:  duration.Milliseconds(),
		ReportID:    reportID,
		Error:       firstErr,
	}
}

func summarizeRuns(runs []api.ProviderRun) *api.ProviderSummary {
	sum := &api.ProviderSummary{Selected: len(runs)}
	for _, r := range runs {
		switch r.Status {
		case api.CapabilityStatusCompleted:
			sum.Completed++
		case api.CapabilityStatusPartial:
			sum.Partial++
		case api.CapabilityStatusErrored:
			sum.Errored++
		default:
			sum.Undetermined++
		}
	}
	return sum
}
