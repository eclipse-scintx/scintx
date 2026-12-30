// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package gateway

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/eclipse-scintx/scintx/adapter"
	"github.com/eclipse-scintx/scintx/api"
	"github.com/eclipse-scintx/scintx/internal/config"
)

const markedFinding = "GHSA-only-once"

// markedAdapter reports one finding that is easy to count in a stored row.
func markedAdapter() adapter.ProviderAdapter {
	return stubSpecAdapter{
		desc: adapter.AdapterDescriptor{
			Slug: "marked", AdapterVersion: "0.1.0", SupportedSchemaVersion: api.SchemaVersionV1,
			SupportedInputs: adapter.SupportedInputs{Types: []adapter.ArtifactInputType{adapter.InputTypePURL}},
			Capabilities: map[adapter.Capability]adapter.CapabilityDescriptor{
				adapter.CapabilityVulnerabilities: {Checks: []adapter.Check{adapter.CheckKnownVulnerabilities}},
			},
		},
		rep: adapter.ProviderReport{Capabilities: map[adapter.Capability]adapter.CapabilityReport{
			adapter.CapabilityVulnerabilities: adapter.NewCompletedCapabilityReport(adapter.CheckKnownVulnerabilities, []adapter.Finding{{
				ID: "GHSA-1", Type: adapter.FindingTypeVulnerability, Severity: adapter.SeverityLow, Title: markedFinding,
			}}),
		}},
	}
}

// A row holds the provider reports once, and a client still gets both lists.
func TestStoredReportsAreNotRepeated(t *testing.T) {
	check := func(t *testing.T, store *SQLStore) {
		ctx := context.Background()
		orch := NewOrchestratorWithAdapters(config.Default(), store, nil, nil, markedAdapter())
		defer orch.Shutdown()
		sub := mustSubmit(t, orch, api.ArtifactInput{PURL: "pkg:npm/lodash@4.17.20"})
		got := waitForStatus(t, store, sub.ID, api.SubmissionCompleted)

		var row string
		query := store.dialect(`SELECT payload_json FROM submissions WHERE id = ?`, `SELECT payload_json FROM submissions WHERE id = $1`)
		if err := store.db.QueryRowContext(ctx, query, sub.ID).Scan(&row); err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(row, markedFinding); n != 1 {
			t.Errorf("the row holds the finding %d times, want once", n)
		}
		response, err := json.Marshal(got)
		if err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(string(response), markedFinding); n != 2 {
			t.Errorf("the response holds the finding %d times, want it in reports and in aggregateReport", n)
		}
	}
	t.Run("sqlite", func(t *testing.T) {
		store, err := OpenSQLStore("file:" + filepath.ToSlash(filepath.Join(t.TempDir(), "payload.db")))
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		check(t, store)
	})
	t.Run("postgresql", func(t *testing.T) { check(t, openPostgresTestStore(t)) })
}

func TestSubmissionPayloadLosesNothing(t *testing.T) {
	one := []api.ProviderReport{{Provider: "one", ProviderRunID: "run-1"}}
	two := []api.ProviderReport{{Provider: "two", ProviderRunID: "run-2"}}
	submission := func(reports []api.ProviderReport, aggregate *api.AggregateReport) api.Submission {
		return api.Submission{ID: "s", Status: api.SubmissionCompleted, AcceptedAt: time.Unix(0, 0).UTC(), Reports: reports, AggregateReport: aggregate}
	}
	for name, sub := range map[string]api.Submission{
		"no aggregate report": submission(one, nil),
		"one shared list":     submission(one, &api.AggregateReport{ProviderReports: one}),
		"no provider ran":     submission(nil, &api.AggregateReport{ProviderReports: []api.ProviderReport{}}),
		"different lists":     submission(one, &api.AggregateReport{ProviderReports: two}),
	} {
		t.Run(name, func(t *testing.T) {
			want, err := json.Marshal(sub)
			if err != nil {
				t.Fatal(err)
			}
			// Twice, because a claim reads a row and writes it back.
			for range 2 {
				payload, err := encodeSubmission(sub)
				if err != nil {
					t.Fatal(err)
				}
				if after, _ := json.Marshal(sub); string(after) != string(want) {
					t.Fatalf("encoding changed the submission to %s", after)
				}
				if sub, err = decodeSubmission(payload); err != nil {
					t.Fatal(err)
				}
			}
			if got, _ := json.Marshal(sub); string(got) != string(want) {
				t.Errorf("got %s, want %s", got, want)
			}
		})
	}

	t.Run("a row that repeats the reports", func(t *testing.T) {
		row, err := json.Marshal(submission(one, &api.AggregateReport{ProviderReports: one}))
		if err != nil {
			t.Fatal(err)
		}
		sub, err := decodeSubmission(string(row))
		if err != nil || len(sub.AggregateReport.ProviderReports) != 1 {
			t.Errorf("got %+v err=%v, want the stored list", sub.AggregateReport, err)
		}
	})
}
