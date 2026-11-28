// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package ossindex

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/eclipse-scintx/scintx/adapter"
)

// This file implements the canonical OSS Index v3 evaluation flow against
// Sonatype Guide's Compatibility API (#95, #96, #98).
// All Sonatype OSS Index deviations from the canonical PURL specification are
// isolated behind adaptPURLForOSSIndex in qualifiers.go.

// Evaluate validates the submitted PURL against the canonical PURL
// specification, adapts the coordinate across OSS Index's PURL conformance
// boundary, queries POST /api/v3/component-report, and normalizes any returned
// component vulnerabilities into a SCINTX ProviderReport.
func (a *Adapter) Evaluate(ctx context.Context, req adapter.EvaluationRequest) (*adapter.EvaluationResult, error) {
	canonical, err := adapter.ParseVersionedPURL(AdapterSlug, req.Artifact.PURL, supportedPURLTypes)
	if err != nil {
		return nil, err
	}

	queryCoord, err := adaptPURLForOSSIndex(canonical)
	if err != nil {
		return nil, err
	}

	if !slices.Contains(req.RequestedCapabilities, adapter.CapabilityVulnerabilities) {
		return nil, &adapter.AdapterError{
			Code:      adapter.ErrUnsupportedInput,
			Message:   "ossindex adapter does not support any of the requested capabilities",
			Retryable: false,
		}
	}

	if a.httpClient != nil && a.httpClient.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, a.httpClient.Timeout)
		defer cancel()
	}

	reports, rawBody, err := a.queryComponentReport(ctx, queryCoord)
	if err != nil {
		return nil, err
	}

	findings := make([]adapter.Finding, 0)
	for _, comp := range reports {
		for _, v := range comp.Vulnerabilities {
			findings = append(findings, normalizeFinding(comp, v, canonical.String))
		}
	}

	capabilities := map[adapter.Capability]adapter.CapabilityReport{
		adapter.CapabilityVulnerabilities: adapter.NewCompletedCapabilityReport(
			adapter.CheckKnownVulnerabilities,
			findings,
		),
	}

	rawEvidence, err := json.Marshal(map[string]any{
		adapter.EvidenceKeyComponents: json.RawMessage(rawBody),
		adapter.EvidenceKeyCount:      len(findings),
	})
	if err != nil {
		return nil, &adapter.AdapterError{
			Code:    adapter.ErrMalformedResponse,
			Message: "failed to encode OSS Index evidence map",
			Cause:   err,
		}
	}

	return &adapter.EvaluationResult{
		Report: adapter.ProviderReport{
			SchemaVersion:  adapter.SchemaVersionV1,
			ID:             adapter.NewProviderReportID(AdapterSlug, req.ProviderRunID),
			ProviderRunID:  req.ProviderRunID,
			Provider:       AdapterSlug,
			AdapterVersion: AdapterVersion,
			Capabilities:   capabilities,
			ResponseMetadata: map[string]any{
				// Redacted: the base URL may hold credentials (#98).
				adapter.RespMetaKeyEndpoint:          adapter.RedactEndpoint(a.cfg.BaseURL),
				adapter.RespMetaKeyQueriedCoordinate: queryCoord,
				adapter.RespMetaKeyComponentCount:    len(reports),
			},
		},
		RawProviderResponse: rawEvidence,
	}, nil
}

// validateAndMapPURL preserves the direct unit-test entry point in ossindex_test.go.
func validateAndMapPURL(rawPURL string) (canonicalPURL, queryCoord string, err error) {
	cp, err := adapter.ParseVersionedPURL(AdapterSlug, rawPURL, supportedPURLTypes)
	if err != nil {
		return "", "", err
	}
	coord, err := adaptPURLForOSSIndex(cp)
	if err != nil {
		return "", "", err
	}
	return cp.String, coord, nil
}
