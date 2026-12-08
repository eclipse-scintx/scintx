// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

// Package adapter defines the Eclipse SCINTX provider adapter interface,
// capability and check identifiers, availability status, and error classification.
//
// Every supply-chain security provider integration implements ProviderAdapter.
// Adapters translate an upstream provider's native API into a normalized
// ProviderReport without performing cross-provider orchestration or policy
// evaluation.
package adapter

import (
	"context"

	"github.com/eclipse-scintx/scintx/api"
)

// SchemaVersionV1 is version 1 of the SCINTX Provider Report schema.
// It reuses api.SchemaVersionV1 so the gateway and adapters share one constant.
const SchemaVersionV1 = api.SchemaVersionV1

// ArtifactInput, Digest, ContentMetadata, Capability, Check, ErrorCode, and
// AdapterError reuse the shared domain types from package api so the gateway
// and adapters share one canonical model (#117).
type (
	ArtifactInput   = api.ArtifactInput
	Digest          = api.Digest
	ContentMetadata = api.ContentMetadata
	Capability      = api.Capability
	Check           = api.Check
	ErrorCode       = api.ErrorCode
	AdapterError    = api.AdapterError
)

const (
	CapabilityVulnerabilities = api.CapabilityVulnerabilities
	CapabilityThreats         = api.CapabilityThreats
	CapabilityLicenses        = api.CapabilityLicenses
	CapabilityHealth          = api.CapabilityHealth
	CapabilityIntegrity       = api.CapabilityIntegrity
	CapabilityDependencies    = api.CapabilityDependencies
)

const (
	// Checks under CapabilityVulnerabilities.
	CheckKnownVulnerabilities = api.CheckKnownVulnerabilities
	CheckExploitability       = api.CheckExploitability
	CheckReachability         = api.CheckReachability

	// Checks under CapabilityThreats.
	CheckMalware        = api.CheckMalware
	CheckTyposquatting  = api.CheckTyposquatting
	CheckInstallScripts = api.CheckInstallScripts
	CheckObfuscation    = api.CheckObfuscation

	// Checks under CapabilityLicenses.
	CheckLicenseDetection     = api.CheckLicenseDetection
	CheckLicenseCompatibility = api.CheckLicenseCompatibility

	// Checks under CapabilityHealth.
	CheckMaintainerActivity = api.CheckMaintainerActivity
	CheckScorecard          = api.CheckScorecard
	CheckAbandonment        = api.CheckAbandonment

	// Checks under CapabilityIntegrity.
	CheckSignatureVerification = api.CheckSignatureVerification
	CheckSLSAProvenance        = api.CheckSLSAProvenance
	CheckChecksumMatch         = api.CheckChecksumMatch

	// Checks under CapabilityDependencies.
	CheckDependencyGraph = api.CheckDependencyGraph
	CheckSBOMExtraction  = api.CheckSBOMExtraction
)

// ArtifactInputType identifies how an artifact was supplied to the gateway.
type ArtifactInputType string

const (
	InputTypePURL    ArtifactInputType = "purl"
	InputTypeDigest  ArtifactInputType = "digest"
	InputTypeContent ArtifactInputType = "content"
)

// ProviderAdapter is the contract implemented by every SCINTX provider adapter.
type ProviderAdapter interface {
	// Descriptor returns static metadata about the adapter, its supported
	// artifact inputs, and the capabilities and checks it implements.
	Descriptor() AdapterDescriptor

	// CheckAvailability verifies adapter settings, credentials, and upstream
	// reachability. The gateway uses this result to populate provider
	// availability and exclusion reasons in the Aggregate Report.
	CheckAvailability(ctx context.Context) AvailabilityStatus

	// Evaluate queries the upstream provider for the requested capabilities and
	// returns a normalized ProviderReport together with the raw upstream payload.
	// If the upstream call fails or returns an invalid payload, Evaluate must
	// return an *AdapterError rather than an empty completed report.
	Evaluate(ctx context.Context, req EvaluationRequest) (*EvaluationResult, error)
}

// AdapterDescriptor declares static adapter identity, input support, and capabilities.
type AdapterDescriptor struct {
	Slug                   string                              `json:"slug"`
	AdapterVersion         string                              `json:"adapterVersion"`
	SupportedSchemaVersion string                              `json:"supportedSchemaVersion"`
	SupportedInputs        SupportedInputs                     `json:"supportedInputs"`
	Capabilities           map[Capability]CapabilityDescriptor `json:"capabilities"`
}

// CapabilityDescriptor lists the specific checks an adapter implements under a capability.
type CapabilityDescriptor struct {
	Checks []Check `json:"checks"`
}

// SupportedInputs defines the artifact input forms accepted by an adapter.
type SupportedInputs struct {
	Types            []ArtifactInputType `json:"types"`
	Ecosystems       []Ecosystem         `json:"ecosystems,omitempty"`
	DigestAlgorithms []DigestAlgorithm   `json:"digestAlgorithms,omitempty"`
	MaxContentBytes  int64               `json:"maxContentBytes,omitempty"`
}

// EvaluationRequest holds the validated artifact and context for one Provider Run.
type EvaluationRequest struct {
	SubmissionID          string        `json:"submissionId"`
	ProviderRunID         string        `json:"providerRunId"`
	Artifact              ArtifactInput `json:"artifact"`
	RequestedCapabilities []Capability  `json:"requestedCapabilities"`
}

// EvaluationResult pairs the normalized ProviderReport with raw upstream bytes.
type EvaluationResult struct {
	Report              ProviderReport
	RawProviderResponse []byte
}

const (
	ErrUnsupportedInput    = api.ErrUnsupportedInput
	ErrAuthFailed          = api.ErrAuthFailed
	ErrRateLimited         = api.ErrRateLimited
	ErrTimeout             = api.ErrTimeout
	ErrUpstreamUnavailable = api.ErrUpstreamUnavailable
	ErrMalformedResponse   = api.ErrMalformedResponse
)
