// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package gateway

import (
	"context"
	"testing"

	"github.com/eclipse-scintx/scintx/adapter"
	"github.com/eclipse-scintx/scintx/api"
)

// This file holds helpers for the adapter execution tests (#97).

// Reports are stored in adapter registration order. The adapter tests always
// register OSV first and OSS Index second.
const (
	osvReport      = 0
	ossIndexReport = 1
)

// mustSubmit submits an artifact and stops the test when the submit fails.
// A dropped submit error would show up later as a confusing status timeout
// on an empty submission ID.
func mustSubmit(t *testing.T, orch *Orchestrator, artifact api.ArtifactInput) api.Submission {
	t.Helper()
	sub, err := orch.Submit(context.Background(), artifact)
	if err != nil {
		t.Fatalf("Submit(%+v) failed: %v", artifact, err)
	}
	return sub
}

// vulnFindingIDs returns the IDs of all findings in rep, across every
// capability and check.
func vulnFindingIDs(rep adapter.ProviderReport) []string {
	var ids []string
	for _, capRep := range rep.Capabilities {
		for _, check := range capRep.Checks {
			for _, f := range check.Findings {
				ids = append(ids, f.ID)
			}
		}
	}
	return ids
}

// vulnCheck returns the known_vulnerabilities check report from rep.
func vulnCheck(rep adapter.ProviderReport) adapter.CheckReport {
	return rep.Capabilities[adapter.CapabilityVulnerabilities].Checks[adapter.CheckKnownVulnerabilities]
}
