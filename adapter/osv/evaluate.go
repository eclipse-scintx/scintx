// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package osv

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/eclipse-scintx/scintx/adapter"
)

// This file implements the canonical OSV v1 evaluation flow (#94, #96, #98).
// All OSV.dev deviations from the canonical PURL specification are isolated
// behind adaptPURL in conformance.go and conformance_vscode.go.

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

	var wantVulns, wantThreats bool
	for _, c := range req.RequestedCapabilities {
		switch c {
		case adapter.CapabilityVulnerabilities:
			wantVulns = true
		case adapter.CapabilityThreats:
			wantThreats = true
		}
	}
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

	// Bound the entire evaluation (pagination, fallback queries, and stub
	// hydration collectively) by the adapter's configured timeout (#94, #97).
	if a.httpClient != nil && a.httpClient.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, a.httpClient.Timeout)
		defer cancel()
	}

	// 1. Execute the primary canonical PURL query when supported by OSV.
	var vulns []Vulnerability
	var rawPages []json.RawMessage
	if plan.SendPURLQuery {
		vulns, rawPages, err = a.queryAllPages(ctx, QueryRequest{
			Package: &PackageQuery{PURL: plan.QueryPURL},
		})
		if err != nil {
			return nil, err
		}
	}

	// 2. Execute conformance fallback queries when OSV's PURL index misses
	// canonical PURLs, deduplicating returned advisories by ID (#96).
	var fallbackEco, fallbackPkg string
	var fallbackTried []string
	if len(vulns) == 0 {
		seenIDs := make(map[string]struct{})
		for _, fbReq := range plan.FallbackQueries {
			fbVulns, fbPages, fbErr := a.queryAllPages(ctx, fbReq)
			if fbErr != nil {
				return nil, fbErr
			}
			if fbReq.Package != nil {
				fallbackTried = append(fallbackTried, fbReq.Package.Ecosystem+"/"+fbReq.Package.Name)
			}
			rawPages = append(rawPages, fbPages...)
			if len(fbVulns) > 0 && fallbackEco == "" && fbReq.Package != nil {
				fallbackEco = fbReq.Package.Ecosystem
				fallbackPkg = fbReq.Package.Name
			}
			for _, v := range fbVulns {
				if v.ID != "" {
					if _, dup := seenIDs[v.ID]; dup {
						continue
					}
					seenIDs[v.ID] = struct{}{}
				}
				vulns = append(vulns, v)
			}
		}
	}

	// 3. Retrieve full records via GET /v1/vulns/{id} for any stub entries (#94).
	hydratedVulns, hydratedRaw, err := a.hydrateRecords(ctx, vulns)
	if err != nil {
		return nil, err
	}

	// 4. Normalize active records into the requested SCINTX capabilities and checks.
	// Withdrawn advisories are excluded from active findings (#94, #98).
	vulnFindings := make([]adapter.Finding, 0)
	threatFindings := make([]adapter.Finding, 0)
	for _, v := range hydratedVulns {
		if strings.TrimSpace(v.Withdrawn) != "" {
			continue
		}
		if strings.HasPrefix(v.ID, malwareIDPrefix) {
			if wantThreats {
				threatFindings = append(threatFindings, normalizeFinding(v, canonical.String, true))
			}
			continue
		}
		if wantVulns {
			vulnFindings = append(vulnFindings, normalizeFinding(v, canonical.String, false))
		}
	}

	capabilities := make(map[adapter.Capability]adapter.CapabilityReport)
	if wantVulns {
		capabilities[adapter.CapabilityVulnerabilities] = adapter.NewCompletedCapabilityReport(adapter.CheckKnownVulnerabilities, vulnFindings)
	}
	if wantThreats {
		capabilities[adapter.CapabilityThreats] = adapter.NewCompletedCapabilityReport(adapter.CheckMalware, threatFindings)
	}

	respMeta := map[string]any{
		adapter.RespMetaKeyEndpoint:  adapter.RedactEndpoint(a.cfg.BaseURL),
		adapter.RespMetaKeyPageCount: len(rawPages),
	}
	if plan.SendPURLQuery {
		respMeta[adapter.RespMetaKeyQueryPURL] = plan.QueryPURL
	}
	if len(fallbackTried) > 0 {
		respMeta[adapter.RespMetaKeyFallbackQueries] = fallbackTried
	}
	if len(hydratedRaw) > 0 {
		respMeta[adapter.RespMetaKeyHydratedRecordCount] = len(hydratedRaw)
	}
	if fallbackEco != "" {
		respMeta[adapter.RespMetaKeyFallbackEcosystem] = fallbackEco
		respMeta[adapter.RespMetaKeyFallbackPackageName] = fallbackPkg
	}

	evidenceMap := map[string]any{adapter.EvidenceKeyPages: rawPages, adapter.EvidenceKeyCount: len(hydratedVulns)}
	if len(hydratedRaw) > 0 {
		evidenceMap[adapter.EvidenceKeyHydratedRecords] = hydratedRaw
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
			ResponseMetadata: respMeta,
		},
		RawProviderResponse: rawEvidence,
	}, nil
}
