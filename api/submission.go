// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package api

import (
	"fmt"
	"slices"
	"time"
)

// SubmissionStatus represents the explicit lifecycle state of a gateway submission.
//
// The permitted state transitions are in submissionTransitions.
//
// What the three terminal states mean:
//
//   - completed: every provider adapter that ran produced a report.
//   - partial: at least one adapter produced a report and at least one failed.
//     The failed adapter's report has the status "errored" and names the
//     reason. It exists so that one failing provider does not throw away
//     the result of another, and so that a client can see at the top level
//     that the result is not complete.
//   - failed: no adapter produced a report. Nothing scanned the artifact.
type SubmissionStatus string

const (
	SubmissionAccepted  SubmissionStatus = "accepted"
	SubmissionRunning   SubmissionStatus = "running"
	SubmissionCompleted SubmissionStatus = "completed"
	SubmissionPartial   SubmissionStatus = "partial"
	SubmissionFailed    SubmissionStatus = "failed"
)

// IsValid reports whether s is a known SubmissionStatus value.
func (s SubmissionStatus) IsValid() bool {
	switch s {
	case SubmissionAccepted, SubmissionRunning, SubmissionCompleted, SubmissionPartial, SubmissionFailed:
		return true
	default:
		return false
	}
}

// IsTerminal reports whether s is a terminal submission state (completed,
// partial, or failed).
func (s SubmissionStatus) IsTerminal() bool {
	return s == SubmissionCompleted || s == SubmissionPartial || s == SubmissionFailed
}

// SubmissionReason states why a submission reached its terminal status (#116).
// It is empty while a submission is accepted or running, and set when the
// submission reaches completed, partial, or failed.
type SubmissionReason string

const (
	ReasonAllProvidersCompleted  SubmissionReason = "all_providers_completed"
	ReasonPartialProviderFailure SubmissionReason = "partial_provider_failure"
	ReasonAllProvidersFailed     SubmissionReason = "all_providers_failed"
	ReasonUnsupportedArtifact    SubmissionReason = "unsupported_artifact"
	ReasonNoProvidersConfigured  SubmissionReason = "no_providers_configured"
	ReasonExecutionTimeout       SubmissionReason = "execution_timeout"
	ReasonMaxAttemptsExceeded    SubmissionReason = "max_attempts_exceeded"
	ReasonInternalError          SubmissionReason = "internal_error"
)

// terminalReasons maps each terminal status to the completion reasons it
// allows. The first entry for each status is its default reason. Non-terminal
// statuses have no entry and must keep an empty reason.
var terminalReasons = map[SubmissionStatus][]SubmissionReason{
	SubmissionCompleted: {ReasonAllProvidersCompleted},
	SubmissionPartial:   {ReasonPartialProviderFailure},
	SubmissionFailed: {
		ReasonAllProvidersFailed,
		ReasonUnsupportedArtifact,
		ReasonNoProvidersConfigured,
		ReasonExecutionTimeout,
		ReasonMaxAttemptsExceeded,
		ReasonInternalError,
	},
}

// ValidFor reports whether r is a valid completion reason for status.
func (r SubmissionReason) ValidFor(status SubmissionStatus) bool {
	if !status.IsTerminal() {
		return r == ""
	}
	return slices.Contains(terminalReasons[status], r)
}

// submissionNew is the status of a submission that was not accepted yet.
const submissionNew SubmissionStatus = ""

// submissionTransitions is the submission state machine: each status maps to
// the statuses that may follow it. A terminal status has no row, so nothing
// may follow it.
var submissionTransitions = map[SubmissionStatus][]SubmissionStatus{
	submissionNew:      {SubmissionAccepted},
	SubmissionAccepted: {SubmissionRunning, SubmissionFailed},
	// running -> running lets an in-flight submission be claimed again and
	// completed after its lease expired across a gateway restart.
	//
	// "completed" and "partial" are reachable from "running" only: both
	// need an adapter to have run.
	SubmissionRunning: {SubmissionRunning, SubmissionCompleted, SubmissionPartial, SubmissionFailed},
}

// CanTransition reports whether a transition from current to next is permitted
// by the submission state machine. Unknown states or transitions out of
// terminal states are rejected (fail-closed).
func CanTransition(current, next SubmissionStatus) bool {
	return slices.Contains(submissionTransitions[current], next)
}

// ProviderSummary summarizes provider run counts on the submission status response (#75).
type ProviderSummary struct {
	Selected     int `json:"selected"`
	Completed    int `json:"completed"`
	Partial      int `json:"partial"`
	Undetermined int `json:"undetermined"`
	Errored      int `json:"errored"`
}

// Submission is the public resource returned by POST /v1/submissions and
// GET /v1/submissions/{id}.
type Submission struct {
	SchemaVersion string           `json:"schemaVersion"`
	ID            string           `json:"id"`
	Status        SubmissionStatus `json:"status"`
	Reason        SubmissionReason `json:"reason,omitempty"`
	Attempts      int              `json:"attempts,omitempty"`
	// Interruptions counts attempts that a graceful gateway shutdown cut
	// short. Those attempts were not the submission's fault, so they do not
	// count toward the attempt cap (see AttemptsExhausted).
	Interruptions   int              `json:"interruptions,omitempty"`
	AcceptedAt      time.Time        `json:"acceptedAt"`
	CompletedAt     *time.Time       `json:"completedAt,omitempty"`
	Artifact        ArtifactInput    `json:"artifact"`
	Policy          *PolicyReportRef `json:"policy,omitempty"`
	ProviderSummary *ProviderSummary `json:"providerSummary,omitempty"`
	EvidenceStatus  EvidenceStatus   `json:"evidenceStatus,omitempty"`
	PolicyVerdict   PolicyVerdict    `json:"policyVerdict,omitempty"`
	Reports         []ProviderReport `json:"reports,omitempty"`
	AggregateReport *AggregateReport `json:"aggregateReport,omitempty"`
	PolicyReport    *PolicyReport    `json:"policyReport,omitempty"`
	Error           string           `json:"error,omitempty"`
	// PolicySnapshot carries accepted rules between workers. Only the store
	// serializes this definition. Public responses expose the reference above.
	PolicySnapshot *PolicyDefinition `json:"-"`
}

// AttemptsExhausted reports whether the submission has used up its attempt
// budget of maxAttempts.
//
// Attempts is also the fencing token, so it must only ever go up. That is why
// a shutdown does not hand an attempt back by lowering Attempts. Instead the
// shutdown adds one to Interruptions, and the budget check subtracts it here.
// Without it, three deploys during one long scan would fail the scan for good.
func (s Submission) AttemptsExhausted(maxAttempts int) bool {
	return s.Attempts-s.Interruptions >= maxAttempts
}

// TransitionTo validates and applies a state transition on the Submission.
// It fails closed if the transition is invalid or if a failed transition omits
// an error reason.
func (s *Submission) TransitionTo(next SubmissionStatus, errMsg string, at time.Time) error {
	if !CanTransition(s.Status, next) {
		return fmt.Errorf("invalid submission state transition from %q to %q", s.Status, next)
	}
	if next == SubmissionFailed && errMsg == "" {
		return fmt.Errorf("failed submission transition requires a non-empty error reason")
	}
	// Non-failed states must never carry a submission-level error reason.
	if next != SubmissionFailed && errMsg != "" {
		return fmt.Errorf("non-failed submission status %q cannot have an error reason", next)
	}
	reason := s.Reason
	if next.IsTerminal() && reason == "" {
		reason = terminalReasons[next][0]
	}
	if !reason.ValidFor(next) {
		return fmt.Errorf("invalid submission reason %q for status %q", reason, next)
	}
	if !next.IsTerminal() && (s.PolicyReport != nil || s.AggregateReport != nil || s.ProviderSummary != nil || s.EvidenceStatus != "" || s.PolicyVerdict != "") {
		return fmt.Errorf("non-terminal submission status %q cannot have terminal report fields", next)
	}
	if s.PolicyReport != nil && !s.PolicyReport.PolicyVerdict.IsValid() {
		return fmt.Errorf("invalid policy verdict %q", s.PolicyReport.PolicyVerdict)
	}
	if s.PolicyVerdict != "" && !s.PolicyVerdict.IsValid() {
		return fmt.Errorf("invalid policy verdict %q", s.PolicyVerdict)
	}
	s.Status = next
	s.Reason = reason
	if next == SubmissionFailed {
		s.Error = errMsg
	} else {
		s.Error = ""
	}
	if next.IsTerminal() {
		ts := at.UTC()
		s.CompletedAt = &ts
	}
	return nil
}

// ProblemDetails is an RFC 9457 / RFC 7807 error response body.
type ProblemDetails struct {
	Type   string `json:"type"`
	Title  string `json:"title"`
	Status int    `json:"status"`
	Detail string `json:"detail,omitempty"`
}
