// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package osv

import (
	"context"
	"encoding/json"
	"slices"
	"strings"

	"github.com/eclipse-scintx/scintx/adapter"
)

// malwareIDPrefix identifies OSV malicious-package advisories (MAL-*).
const malwareIDPrefix = "MAL-"

// Evaluate validates the submitted PURL against the canonical PURL
// specification, derives the OSV query plan across any upstream PURL
// conformance gaps, hydrates stub records via GET /v1/vulns/{id}, and returns
// a normalized ProviderReport.
func (a *Adapter) Evaluate(ctx context.Context, req adapter.EvaluationRequest) (*adapter.EvaluationResult, error) {
	// Parse the purl as the client wrote it. The canonical result is the same
	// as for req.Artifact.PURL. The client's letter case is kept next to it,
	// which conformance_vscode.go needs (OSV-2).
	canonical, err := adapter.ParseVersionedPURL(AdapterSlug, adapter.SubmittedPURLOf(req.Artifact), supportedPURLTypes)
	if err != nil {
		return nil, err
	}

	wantVulns := slices.Contains(req.RequestedCapabilities, adapter.CapabilityVulnerabilities)
	wantThreats := slices.Contains(req.RequestedCapabilities, adapter.CapabilityThreats)
	if !wantVulns && !wantThreats {
		return nil, &adapter.AdapterError{
			Code:      adapter.ErrUnsupportedInput,
			Message:   "osv adapter does not support any of the requested capabilities",
			Retryable: false,
		}
	}

	plan, err := adaptPURL(canonical)
	if err != nil {
		return nil, err
	}

	evalCtx, cancel := adapter.WithClientTimeout(ctx, a.httpClient)
	defer cancel()

	answer, err := a.runQueryPlan(evalCtx, plan)
	if err != nil {
		return nil, adapter.CapRetryAfter(ctx, err)
	}
	records, fetchedRaw, err := a.hydrateRecords(evalCtx, answer.vulns)
	if err != nil {
		return nil, adapter.CapRetryAfter(ctx, err)
	}

	vulnFindings, threatFindings := partitionFindings(records, canonical.String, wantVulns, wantThreats)
	capabilities := make(map[adapter.Capability]adapter.CapabilityReport)
	if wantVulns {
		capabilities[adapter.CapabilityVulnerabilities] = adapter.NewCompletedCapabilityReport(adapter.CheckKnownVulnerabilities, vulnFindings)
	}
	if wantThreats {
		capabilities[adapter.CapabilityThreats] = adapter.NewCompletedCapabilityReport(adapter.CheckMalware, threatFindings)
	}

	evidenceMap := map[string]any{adapter.EvidenceKeyPages: answer.rawPages, adapter.EvidenceKeyCount: len(records)}
	if len(fetchedRaw) > 0 {
		evidenceMap[adapter.EvidenceKeyHydratedRecords] = fetchedRaw
	}
	rawEvidence, err := json.Marshal(evidenceMap)
	if err != nil {
		return nil, &adapter.AdapterError{
			Code:    adapter.ErrMalformedResponse,
			Message: "failed to encode OSV evidence map",
			Cause:   err,
		}
	}

	return &adapter.EvaluationResult{
		Report: adapter.ProviderReport{
			SchemaVersion:    adapter.SchemaVersionV1,
			ID:               adapter.NewProviderReportID(AdapterSlug, req.ProviderRunID),
			ProviderRunID:    req.ProviderRunID,
			Provider:         AdapterSlug,
			AdapterVersion:   AdapterVersion,
			Capabilities:     capabilities,
			ResponseMetadata: a.responseMetadata(plan, answer, len(fetchedRaw)),
		},
		RawProviderResponse: rawEvidence,
	}, nil
}

// partitionFindings normalizes the active records into the findings of the
// requested capabilities. A MAL-* record is a threat finding. Every other
// record is a vulnerability finding. Withdrawn advisories are left out
// (#94, #98).
//
// Both results are non-nil, so a clean report holds an empty list.
func partitionFindings(records []Vulnerability, artifactPURL string, wantVulns, wantThreats bool) (vulns, threats []adapter.Finding) {
	vulns = make([]adapter.Finding, 0)
	threats = make([]adapter.Finding, 0)
	for _, v := range records {
		if strings.TrimSpace(v.Withdrawn) != "" {
			continue
		}
		isMalware := strings.HasPrefix(v.ID, malwareIDPrefix)
		switch {
		case isMalware && wantThreats:
			threats = append(threats, normalizeFinding(v, artifactPURL, true))
		case !isMalware && wantVulns:
			vulns = append(vulns, normalizeFinding(v, artifactPURL, false))
		}
	}
	return vulns, threats
}

// responseMetadata records where the answer came from: the endpoint, the
// queries that were sent, and how many pages and full records were fetched.
// The endpoint is redacted, because the base URL may hold credentials (#98).
func (a *Adapter) responseMetadata(plan osvQueryPlan, answer queryPlanAnswer, fetchedRecordCount int) map[string]any {
	meta := map[string]any{
		adapter.RespMetaKeyEndpoint:  adapter.RedactEndpoint(a.cfg.BaseURL),
		adapter.RespMetaKeyPageCount: len(answer.rawPages),
	}
	if plan.SendPURLQuery {
		meta[adapter.RespMetaKeyQueryPURL] = plan.QueryPURL
	}
	if len(answer.fallbackTried) > 0 {
		meta[adapter.RespMetaKeyFallbackQueries] = answer.fallbackTried
	}
	if fetchedRecordCount > 0 {
		meta[adapter.RespMetaKeyHydratedRecordCount] = fetchedRecordCount
	}
	if answer.fallbackEcosystem != "" {
		meta[adapter.RespMetaKeyFallbackEcosystem] = answer.fallbackEcosystem
		meta[adapter.RespMetaKeyFallbackPackageName] = answer.fallbackPackage
	}
	return meta
}
