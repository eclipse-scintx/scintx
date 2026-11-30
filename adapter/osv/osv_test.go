// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package osv

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/eclipse-scintx/scintx/adapter"
)

func TestDescriptor(t *testing.T) {
	a := NewAdapter(Config{}, nil)
	d := a.Descriptor()

	if d.Slug != AdapterSlug || d.AdapterVersion != AdapterVersion || d.SupportedSchemaVersion != adapter.SchemaVersionV1 {
		t.Fatalf("unexpected descriptor identity: %+v", d)
	}
	if !slices.Equal(d.SupportedInputs.Types, []adapter.ArtifactInputType{adapter.InputTypePURL}) {
		t.Fatalf("unexpected input types: %+v", d.SupportedInputs.Types)
	}
	for _, eco := range []adapter.Ecosystem{
		adapter.EcosystemNPM, adapter.EcosystemPyPI, adapter.EcosystemGolang,
		adapter.EcosystemMaven, adapter.EcosystemVSCodeExtension,
	} {
		if !slices.Contains(d.SupportedInputs.Ecosystems, eco) {
			t.Fatalf("expected ecosystem %q in %v", eco, d.SupportedInputs.Ecosystems)
		}
	}
	if !slices.Equal(d.Capabilities[adapter.CapabilityVulnerabilities].Checks, []adapter.Check{adapter.CheckKnownVulnerabilities}) {
		t.Fatalf("unexpected vulnerabilities checks: %+v", d.Capabilities[adapter.CapabilityVulnerabilities])
	}
	if !slices.Equal(d.Capabilities[adapter.CapabilityThreats].Checks, []adapter.Check{adapter.CheckMalware}) {
		t.Fatalf("unexpected threats checks: %+v", d.Capabilities[adapter.CapabilityThreats])
	}
}

// TestQueryPaginationAndStubHydration verifies that Evaluate follows
// next_page_token across /v1/query pages and fetches full records from
// GET /v1/vulns/{id} whenever a query entry is a stub (#94, #98).
func TestQueryPaginationAndStubHydration(t *testing.T) {
	var vulnEndpointCalled bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-mirror-token" {
			http.Error(w, "missing bearer token", http.StatusUnauthorized)
			return
		}
		if r.URL.RawQuery != "view=summary" {
			http.NotFound(w, r)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/mirror"+queryBatchEndpoint:
			_, _ = w.Write([]byte(`{"results":[]}`))
			return
		case r.Method == http.MethodPost && r.URL.Path == "/mirror"+queryEndpoint:
			var q QueryRequest
			_ = json.NewDecoder(r.Body).Decode(&q)
			if q.PageToken == "" {
				_, _ = w.Write([]byte(`{"vulns":[{
					"schema_version":"1.6.0","id":"GHSA-35jh-r3h4-6jhm",
					"summary":"Command Injection in lodash","details":"lodash prior to 4.17.21 allows command injection.",
					"aliases":["CVE-2021-23337"],"related":["CGA-1234"],"upstream":["CVE-2021-23337"],
					"published":"2021-02-15T00:00:00Z","modified":"2023-01-01T00:00:00Z",
					"database_specific":{"severity":"HIGH","cwe_ids":["CWE-77"]},
					"affected":[{"package":{"ecosystem":"npm","name":"lodash","purl":"pkg:npm/lodash"},"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"}],"versions":["4.17.20"]}],
					"references":[{"type":"ADVISORY","url":"https://nvd.nist.gov/vuln/detail/CVE-2021-23337"}]
				},{
					"id":"GHSA-withdrawn-0001","summary":"Retracted false-positive advisory",
					"withdrawn":"2024-01-01T00:00:00Z"
				}],"next_page_token":"page-2"}`))
				return
			}
			if q.PageToken == "page-2" {
				// A stub record: only id and modified. The adapter must
				// fetch the full record from GET /v1/vulns/{id}.
				_, _ = w.Write([]byte(`{"vulns":[{"id":"MAL-2026-0001","modified":"2026-11-24T00:00:00Z"}]}`))
				return
			}
		case r.Method == http.MethodGet && r.URL.Path == "/mirror"+vulnsEndpointPrefix+"MAL-2026-0001":
			vulnEndpointCalled = true
			_, _ = w.Write([]byte(`{"schema_version":"1.6.0","id":"MAL-2026-0001","summary":"Malicious code in package","details":"Exfiltrates environment variables on install.","aliases":["GHSA-malw-0001-0001"]}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	a := NewAdapter(Config{BaseURL: srv.URL + "/mirror?view=summary", RequireAuth: true, BearerToken: "test-mirror-token"}, srv.Client())
	if st := a.CheckAvailability(context.Background()); !st.Available || st.State != adapter.StateReady {
		t.Fatalf("expected mirror with query parameter to be available, got %+v", st)
	}

	res, err := a.Evaluate(context.Background(), adapter.EvaluationRequest{
		SubmissionID: "sub-1", ProviderRunID: "run-1",
		Artifact:              adapter.ArtifactInput{PURL: "pkg:npm/lodash@4.17.20"},
		RequestedCapabilities: []adapter.Capability{adapter.CapabilityVulnerabilities, adapter.CapabilityThreats},
	})
	if err != nil || !vulnEndpointCalled {
		t.Fatalf("Evaluate err=%v vulnEndpointCalled=%v", err, vulnEndpointCalled)
	}

	vulnCheck := res.Report.Capabilities[adapter.CapabilityVulnerabilities].Checks[adapter.CheckKnownVulnerabilities]
	threatCheck := res.Report.Capabilities[adapter.CapabilityThreats].Checks[adapter.CheckMalware]
	if vulnCheck.Status != adapter.CheckStatusEvaluated || len(vulnCheck.Findings) != 1 ||
		threatCheck.Status != adapter.CheckStatusEvaluated || len(threatCheck.Findings) != 1 {
		t.Fatalf("unexpected check reports: vuln=%+v threat=%+v", vulnCheck, threatCheck)
	}
	if res.Report.ID != "report-run-1" || res.Report.ResponseMetadata[adapter.RespMetaKeyPageCount] != 2 ||
		res.Report.ResponseMetadata[adapter.RespMetaKeyHydratedRecordCount] != 1 {
		t.Fatalf("unexpected report provenance: id=%q meta=%+v", res.Report.ID, res.Report.ResponseMetadata)
	}
	vf, tf := vulnCheck.Findings[0], threatCheck.Findings[0]
	if vf.ID != "GHSA-35jh-r3h4-6jhm" || vf.Severity != adapter.SeverityHigh || vf.Type != adapter.FindingTypeVulnerability ||
		!slices.Equal(vf.Identifiers, []string{"GHSA-35jh-r3h4-6jhm", "CVE-2021-23337"}) ||
		vf.Metadata[adapter.MetaKeyPublished] != "2021-02-15T00:00:00Z" ||
		vf.Metadata[adapter.MetaKeyAliases] == nil || vf.Metadata[adapter.MetaKeyRelated] == nil || vf.Metadata[adapter.MetaKeySeverity] == nil {
		t.Fatalf("unexpected vulnerability finding: %+v", vf)
	}
	if tf.ID != "MAL-2026-0001" || tf.Severity != adapter.SeverityCritical || tf.Type != adapter.FindingTypeMalware || len(res.RawProviderResponse) == 0 {
		t.Fatalf("unexpected hydrated malware finding: %+v", tf)
	}
}
