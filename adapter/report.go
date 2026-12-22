// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package adapter

import (
	"errors"

	"github.com/eclipse-scintx/scintx/api"
)

// ProviderReport, CapabilityStatus, CheckStatus, CapabilityReport, CheckReport,
// Severity, FindingType, and Finding reuse the shared report model in package
// api so gateway submissions and provider adapters speak one model (#117).
type (
	ProviderReport   = api.ProviderReport
	CapabilityStatus = api.CapabilityStatus
	CheckStatus      = api.CheckStatus
	CapabilityReport = api.CapabilityReport
	CheckReport      = api.CheckReport
	Severity         = api.Severity
	FindingType      = api.FindingType
	Finding          = api.Finding
)

const (
	CapabilityStatusCompleted    = api.CapabilityStatusCompleted
	CapabilityStatusPartial      = api.CapabilityStatusPartial
	CapabilityStatusUndetermined = api.CapabilityStatusUndetermined
	CapabilityStatusErrored      = api.CapabilityStatusErrored

	CheckStatusEvaluated    = api.CheckStatusEvaluated
	CheckStatusNotEvaluated = api.CheckStatusNotEvaluated
	CheckStatusErrored      = api.CheckStatusErrored

	SeverityCritical = api.SeverityCritical
	SeverityHigh     = api.SeverityHigh
	SeverityMedium   = api.SeverityMedium
	SeverityLow      = api.SeverityLow
	SeverityInfo     = api.SeverityInfo
	SeverityUnknown  = api.SeverityUnknown

	FindingTypeVulnerability = api.FindingTypeVulnerability
	FindingTypeMalware       = api.FindingTypeMalware
	FindingTypeLicense       = api.FindingTypeLicense
	FindingTypeHealth        = api.FindingTypeHealth
	FindingTypeIntegrity     = api.FindingTypeIntegrity
	FindingTypeDependency    = api.FindingTypeDependency
)

// NewCompletedCapabilityReport builds a completed CapabilityReport for a single
// evaluated Check, guaranteeing a non-nil Findings slice (#72).
func NewCompletedCapabilityReport(check Check, findings []Finding) CapabilityReport {
	if findings == nil {
		findings = []Finding{}
	}
	return CapabilityReport{
		Status: CapabilityStatusCompleted,
		Checks: map[Check]CheckReport{
			check: {
				Status:   CheckStatusEvaluated,
				Findings: findings,
			},
		},
	}
}

// NewErroredProviderReport builds a normalized ProviderReport recording full
// provider provenance (providerRunId, provider slug, adapterVersion, and
// errored capability/check states) whenever an adapter run fails (#72, #74, #98).
func NewErroredProviderReport(desc AdapterDescriptor, providerRunID string, err error) ProviderReport {
	var ae *AdapterError
	if errors.As(err, &ae) && ae != nil {
		ae = &AdapterError{Code: ae.Code, Message: ae.Message, Retryable: ae.Retryable}
	} else {
		ae = &AdapterError{Code: ErrUpstreamUnavailable, Message: "provider execution failed"}
	}

	caps := make(map[Capability]CapabilityReport, len(desc.Capabilities))
	for capName, capDesc := range desc.Capabilities {
		checks := make(map[Check]CheckReport, len(capDesc.Checks))
		for _, chk := range capDesc.Checks {
			checks[chk] = CheckReport{
				Status:   CheckStatusErrored,
				Error:    ae,
				Findings: []Finding{},
			}
		}
		caps[capName] = CapabilityReport{
			Status: CapabilityStatusErrored,
			Checks: checks,
		}
	}

	return ProviderReport{
		SchemaVersion:  SchemaVersionV1,
		ID:             NewProviderReportID(desc.Slug, providerRunID),
		ProviderRunID:  providerRunID,
		Provider:       desc.Slug,
		AdapterVersion: desc.AdapterVersion,
		Capabilities:   caps,
	}
}

// NewProviderReportID returns a deterministic ProviderReport ID derived from
// providerRunID. When providerRunID is empty, it returns "" so ProviderReport.ID
// is omitted rather than colliding across runs (#68, #72, #98).
func NewProviderReportID(providerSlug, providerRunID string) string {
	_ = providerSlug
	if providerRunID != "" {
		return "report-" + providerRunID
	}
	return ""
}

// Standardized Finding.Metadata, ProviderReport.ResponseMetadata, and raw
// evidence keys shared across adapters (#98).
const (
	MetaKeySchemaVersion        = "schemaVersion"
	MetaKeyPublished            = "published"
	MetaKeyModified             = "modified"
	MetaKeyWithdrawn            = "withdrawn"
	MetaKeyAliases              = "aliases"
	MetaKeyRelated              = "related"
	MetaKeyUpstream             = "upstream"
	MetaKeySeverity             = "severity"
	MetaKeyAffected             = "affected"
	MetaKeyReferences           = "references"
	MetaKeyDatabaseSpecific     = "databaseSpecific"
	MetaKeyDisplayName          = "displayName"
	MetaKeyCVE                  = "cve"
	MetaKeyCWE                  = "cwe"
	MetaKeyCVSSScore            = "cvssScore"
	MetaKeyCVSSVector           = "cvssVector"
	MetaKeyVersionRanges        = "versionRanges"
	MetaKeyComponentCoordinates = "componentCoordinates"
	MetaKeyComponentReference   = "componentReference"
	MetaKeyComponentDescription = "componentDescription"

	RespMetaKeyEndpoint            = "endpoint"
	RespMetaKeyQueryPURL           = "queryPurl"
	RespMetaKeyQueriedCoordinate   = "queriedCoordinate"
	RespMetaKeyFallbackEcosystem   = "fallbackEcosystem"
	RespMetaKeyFallbackPackageName = "fallbackPackageName"
	RespMetaKeyFallbackQueries     = "fallbackQueries"
	RespMetaKeyPageCount           = "pageCount"
	RespMetaKeyHydratedRecordCount = "hydratedRecordCount"
	RespMetaKeyComponentCount      = "componentCount"

	EvidenceKeyPages           = "pages"
	EvidenceKeyCount           = "count"
	EvidenceKeyHydratedRecords = "hydratedRecords"
	EvidenceKeyComponents      = "components"
)
