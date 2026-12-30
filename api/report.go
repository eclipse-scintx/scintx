// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package api

import "time"

// Capability names a broad SCINTX security analysis category (#68, #71).
// Policies declare capabilities at the top level to select compatible adapters.
type Capability string

const (
	CapabilityVulnerabilities Capability = "vulnerabilities"
	CapabilityThreats         Capability = "threats"
	CapabilityLicenses        Capability = "licenses"
	CapabilityHealth          Capability = "health"
	CapabilityIntegrity       Capability = "integrity"
	CapabilityDependencies    Capability = "dependencies"
)

// IsValid reports whether c is a recognized SCINTX capability.
func (c Capability) IsValid() bool {
	switch c {
	case CapabilityVulnerabilities, CapabilityThreats, CapabilityLicenses,
		CapabilityHealth, CapabilityIntegrity, CapabilityDependencies:
		return true
	default:
		return false
	}
}

// Check identifies a specific analysis check within a Capability (#70, #71).
type Check string

const (
	// Checks under CapabilityVulnerabilities.
	CheckKnownVulnerabilities Check = "known-vulnerabilities"
	CheckExploitability       Check = "exploitability"
	CheckReachability         Check = "reachability"

	// Checks under CapabilityThreats.
	CheckMalware        Check = "malware"
	CheckTyposquatting  Check = "typosquatting"
	CheckInstallScripts Check = "install-scripts"
	CheckObfuscation    Check = "obfuscation"

	// Checks under CapabilityLicenses.
	CheckLicenseDetection     Check = "license-detection"
	CheckLicenseCompatibility Check = "license-compatibility"

	// Checks under CapabilityHealth.
	CheckMaintainerActivity Check = "maintainer-activity"
	CheckScorecard          Check = "scorecard"
	CheckAbandonment        Check = "abandonment"

	// Checks under CapabilityIntegrity.
	CheckSignatureVerification Check = "signature-verification"
	CheckSLSAProvenance        Check = "slsa-provenance"
	CheckChecksumMatch         Check = "checksum-match"

	// Checks under CapabilityDependencies.
	CheckDependencyGraph Check = "dependency-graph"
	CheckSBOMExtraction  Check = "sbom-extraction"
)

// IsValid reports whether c is a recognized SCINTX check.
func (c Check) IsValid() bool {
	switch c {
	case CheckKnownVulnerabilities, CheckExploitability, CheckReachability,
		CheckMalware, CheckTyposquatting, CheckInstallScripts, CheckObfuscation,
		CheckLicenseDetection, CheckLicenseCompatibility,
		CheckMaintainerActivity, CheckScorecard, CheckAbandonment,
		CheckSignatureVerification, CheckSLSAProvenance, CheckChecksumMatch,
		CheckDependencyGraph, CheckSBOMExtraction:
		return true
	default:
		return false
	}
}

// ProviderReport is the normalized output of a single Provider Run (#68, #72, #98, #117).
type ProviderReport struct {
	SchemaVersion    string                          `json:"schemaVersion"`
	ID               string                          `json:"id,omitempty"`
	ProviderRunID    string                          `json:"providerRunId"`
	Provider         string                          `json:"provider"`
	AdapterVersion   string                          `json:"adapterVersion"`
	Capabilities     map[Capability]CapabilityReport `json:"capabilities"`
	ProviderVerdict  *string                         `json:"providerVerdict"`
	ResponseMetadata map[string]any                  `json:"responseMetadata,omitempty"`
	RawEvidenceRef   string                          `json:"rawEvidenceRef,omitempty"`

	// StartedAt and Duration are when the gateway ran the adapter and for how
	// long. The gateway sets them and publishes them in the ProviderRun.
	StartedAt time.Time     `json:"-"`
	Duration  time.Duration `json:"-"`
}

// CapabilityStatus summarizes check evaluation coverage across a capability.
type CapabilityStatus string

const (
	CapabilityStatusCompleted    CapabilityStatus = "completed"
	CapabilityStatusPartial      CapabilityStatus = "partial"
	CapabilityStatusUndetermined CapabilityStatus = "undetermined"
	CapabilityStatusErrored      CapabilityStatus = "errored"
)

// CheckStatus indicates whether an individual check within a capability was
// evaluated during a Provider Run.
type CheckStatus string

const (
	CheckStatusEvaluated    CheckStatus = "evaluated"
	CheckStatusNotEvaluated CheckStatus = "not_evaluated"
	CheckStatusErrored      CheckStatus = "errored"
)

// CapabilityReport holds the roll-up coverage status and nested check reports
// for one requested capability.
type CapabilityReport struct {
	Status CapabilityStatus      `json:"status"`
	Checks map[Check]CheckReport `json:"checks"`
}

// CheckReport holds the evaluation status, optional error, and attributed
// findings for a single check within a capability.
type CheckReport struct {
	Status   CheckStatus   `json:"status"`
	Error    *AdapterError `json:"error,omitempty"`
	Findings []Finding     `json:"findings"`
}

// ErrorCode classifies adapter execution failures for status tracking and policy rules.
type ErrorCode string

const (
	ErrUnsupportedInput    ErrorCode = "unsupported_artifact_input"
	ErrAuthFailed          ErrorCode = "authentication_failed"
	ErrRateLimited         ErrorCode = "rate_limited"
	ErrTimeout             ErrorCode = "provider_timeout"
	ErrUpstreamUnavailable ErrorCode = "upstream_unavailable"
	ErrMalformedResponse   ErrorCode = "malformed_provider_response"
)

// AdapterError represents a structured failure during provider execution.
type AdapterError struct {
	Code       ErrorCode     `json:"code"`
	Message    string        `json:"message"`
	Retryable  bool          `json:"retryable"`
	RetryAfter time.Duration `json:"-"`
	Cause      error         `json:"-"`
}

// Error returns a concise code-prefixed message.
func (e *AdapterError) Error() string {
	if e == nil {
		return ""
	}
	return string(e.Code) + ": " + e.Message
}

// Unwrap returns the underlying cause so callers can inspect it with errors.Is.
func (e *AdapterError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// Severity represents the normalized severity level of a finding.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
	SeverityUnknown  Severity = "unknown"
)

// FindingType classifies a Finding within its capability (#70, #72).
type FindingType string

const (
	FindingTypeVulnerability FindingType = "vulnerability"
	FindingTypeMalware       FindingType = "malware"
	FindingTypeLicense       FindingType = "license"
	FindingTypeHealth        FindingType = "health"
	FindingTypeIntegrity     FindingType = "integrity"
	FindingTypeDependency    FindingType = "dependency"
)

// Finding represents an individual security issue or observation returned by a provider.
type Finding struct {
	ID          string         `json:"id"`
	Type        FindingType    `json:"type"`
	Severity    Severity       `json:"severity"`
	Title       string         `json:"title"`
	Description string         `json:"description,omitempty"`
	Artifact    *ArtifactInput `json:"artifact,omitempty"`
	Identifiers []string       `json:"identifiers,omitempty"`
	Metadata    map[string]any `json:"metadata,omitempty"`
}

// SubmissionRef identifies the submission inside an AggregateReport (#68).
type SubmissionRef struct {
	ID         string    `json:"id"`
	AcceptedAt time.Time `json:"acceptedAt"`
}

// GatewayConfigRef records the gateway configuration revision and snapshot reference (#68, #73).
type GatewayConfigRef struct {
	Revision    string `json:"revision"`
	SnapshotRef string `json:"snapshotRef"`
}

// GatewayInfo records gateway identity and software version in an AggregateReport (#68).
type GatewayInfo struct {
	InstanceID    string           `json:"instanceId"`
	Version       string           `json:"version"`
	Configuration GatewayConfigRef `json:"configuration"`
}

// PolicySummary records the resolved policy and deadline in an AggregateReport (#68).
type PolicySummary struct {
	ID                   string       `json:"id"`
	Version              string       `json:"version"`
	Capabilities         []Capability `json:"capabilities"`
	EvaluationDeadlineMs int64        `json:"evaluationDeadlineMs"`
}

// ProviderSelection records availability, eligibility, and selection for one provider (#68, #71).
type ProviderSelection struct {
	Slug                string       `json:"slug"`
	AdapterVersion      string       `json:"adapterVersion"`
	Available           bool         `json:"available"`
	Eligible            bool         `json:"eligible"`
	Selected            bool         `json:"selected"`
	MatchedCapabilities []Capability `json:"matched_capabilities"`
	Reasons             []string     `json:"reasons"`
	ProviderRunID       string       `json:"providerRunId,omitempty"`
}

// ProviderRun tracks the execution lifecycle and errors of a selected provider (#68, #72, #75).
type ProviderRun struct {
	ID          string           `json:"id"`
	Provider    string           `json:"provider"`
	Status      CapabilityStatus `json:"status"`
	StartedAt   time.Time        `json:"startedAt"`
	CompletedAt *time.Time       `json:"completedAt"`
	DurationMs  int64            `json:"durationMs"`
	ReportID    *string          `json:"reportId"`
	Error       *AdapterError    `json:"error,omitempty"`
}

// AggregateReport is the immutable snapshot of provider selection, execution, and evidence (#68).
type AggregateReport struct {
	SchemaVersion   string              `json:"schemaVersion"`
	ID              string              `json:"id"`
	Submission      SubmissionRef       `json:"submission"`
	Artifact        ArtifactInput       `json:"artifact"`
	Gateway         GatewayInfo         `json:"gateway"`
	Policy          PolicySummary       `json:"policy"`
	Providers       []ProviderSelection `json:"providers"`
	ProviderRuns    []ProviderRun       `json:"providerRuns"`
	ProviderReports []ProviderReport    `json:"providerReports"`
}
