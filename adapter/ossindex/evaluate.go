// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package ossindex

import (
	"context"
	"encoding/json"
	"slices"
	"strings"

	"github.com/eclipse-scintx/scintx/adapter"
)

// This file implements Evaluate and PURL coordinate validation/mapping for the
// OSS Index adapter against Sonatype Guide's Compatibility API (#95, #96, #98).

// Evaluate queries Sonatype Guide's OSS Index Compatibility API for the
// submitted PURL and normalizes any returned component vulnerabilities into a
// SCINTX ProviderReport.
func (a *Adapter) Evaluate(ctx context.Context, req adapter.EvaluationRequest) (*adapter.EvaluationResult, error) {
	canonicalPURL, queryCoord, err := validateAndMapPURL(req.Artifact.PURL)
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
			findings = append(findings, normalizeFinding(comp, v, canonicalPURL))
		}
	}

	capabilities := map[adapter.Capability]adapter.CapabilityReport{
		adapter.CapabilityVulnerabilities: adapter.NewCompletedCapabilityReport(
			adapter.CheckKnownVulnerabilities,
			findings,
		),
	}

	// All values in the evidence map are JSON-safe types, so this should never fail.
	// We handle the error explicitly rather than discarding it with _ (#98).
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

// validateAndMapPURL verifies that rawPURL is a valid, exact-version PURL in a
// supported OSS Index ecosystem and returns both the canonical SCINTX PURL and
// the minimized coordinate sent to POST /api/v3/component-report (#95, #96, #97).
func validateAndMapPURL(rawPURL string) (canonicalPURL, queryCoord string, err error) {
	canonical, _, err := adapter.ValidateVersionedPURL(AdapterSlug, rawPURL, supportedPURLTypes)
	if err != nil {
		return "", "", err
	}
	// Qualifiers are removed below. First make sure none of them says which
	// package is meant, such as a repository_url for another registry.
	// See qualifiers.go for the rules (#96).
	if err = checkQualifiers(canonical); err != nil {
		return "", "", err
	}
	return canonical, minimizeCoordinate(canonical), nil
}

// minimizeCoordinate adapts a canonical SCINTX PURL for OSS Index where the
// upstream /api/v3/component-report endpoint strays from the PURL spec (#96):
//  1. OSS Index fails to match coordinates containing ?qualifiers or #subpath.
//     Callers must run checkQualifiers first, so only qualifiers that are
//     safe to remove reach this function. The subpath names a path inside
//     the package, and advisories are filed per package, so it is removed.
//     This was confirmed against the live API: "commons-text@1.9" returns
//     CVE-2022-42889, and the same coordinate with "?type=jar" or "#sub"
//     returns nothing.
//  2. '%2B' in the version is sent as a literal '+'. For Go the live API
//     treats both forms the same. Other ecosystems were not checked, so the
//     literal form is kept as the safer one.
//
// The version is otherwise sent exactly as submitted. A leading 'v' used to be
// stripped, first for every ecosystem and later for Go and Composer only.
// A live check showed that this was wrong for both:
//   - Go: the API adds or removes the 'v' itself. "@0.3.7" and "@v0.3.7"
//     return the same result, so stripping did nothing.
//   - Composer: the API matches the version exactly as Packagist lists it.
//     "laravel/framework@v8.0.0" returns 10 advisories and "@8.0.0" returns
//     none. Stripping the 'v' therefore reported vulnerable packages as clean.
func minimizeCoordinate(canonical string) string {
	coord := canonical
	if i := strings.IndexAny(coord, "?#"); i >= 0 {
		coord = coord[:i]
	}
	if at := strings.LastIndex(coord, "@"); at >= 0 {
		coord = coord[:at+1] + strings.ReplaceAll(coord[at+1:], "%2B", "+")
	}
	return coord
}
