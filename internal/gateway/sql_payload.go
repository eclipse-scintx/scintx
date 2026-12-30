// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package gateway

import (
	"encoding/json"

	"github.com/eclipse-scintx/scintx/api"
)

// This file converts a submission to and from the payload_json column.
//
// A finished submission holds its provider reports twice: in Reports and in
// AggregateReport.ProviderReports. The API returns both, but they are the same
// list and can be many megabytes. So the row holds the list once, in "reports",
// and "providerReports" is null.

// encodeSubmission returns the payload_json of sub. It does not change sub.
func encodeSubmission(sub api.Submission) (string, error) {
	if sub.AggregateReport != nil && sameReports(sub.AggregateReport.ProviderReports, sub.Reports) {
		aggregate := *sub.AggregateReport
		aggregate.ProviderReports = nil
		sub.AggregateReport = &aggregate
	}
	payload, err := json.Marshal(sub)
	return string(payload), err
}

// decodeSubmission is the reverse of encodeSubmission. A row that holds its own
// "providerReports" keeps it.
func decodeSubmission(payload string) (api.Submission, error) {
	var sub api.Submission
	if err := json.Unmarshal([]byte(payload), &sub); err != nil {
		return api.Submission{}, err
	}
	if sub.AggregateReport != nil && sub.AggregateReport.ProviderReports == nil {
		sub.AggregateReport.ProviderReports = sub.Reports
	}
	return sub, nil
}

// sameReports reports whether a and b are one list in memory, which is how
// buildAggregateReport and decodeSubmission set them. Lists that only look alike
// are both stored, so encodeSubmission can never lose a difference.
func sameReports(a, b []api.ProviderReport) bool {
	return len(a) > 0 && len(a) == len(b) && &a[0] == &b[0]
}
