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
	"github.com/eclipse-scintx/scintx/api"
)

// TestVSCodeSubmittedSpelling checks OSV-2 on the path the gateway really
// uses: the canonical purl is lowercase and the client's spelling arrives in
// ArtifactInput.SubmittedPURL.
func TestVSCodeSubmittedSpelling(t *testing.T) {
	var names []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q QueryRequest
		_ = json.NewDecoder(r.Body).Decode(&q)
		if q.Package != nil {
			names = append(names, q.Package.Name)
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	a := NewAdapter(Config{BaseURL: srv.URL}, srv.Client())

	// What the gateway stores for a mixed-case submission.
	art, err := api.ValidateAndNormalizeArtifact(api.ArtifactInput{PURL: "pkg:vscode-extension/Acme/Theme-Pro@1.0.2"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if art.PURL != "pkg:vscode-extension/acme/theme-pro@1.0.2" || art.SubmittedPURL == "" {
		t.Fatalf("unexpected normalized artifact: %+v", art)
	}
	for _, tc := range []struct {
		artifact adapter.ArtifactInput
		want     []string
	}{
		// Mixed case: the client's spelling first, then lowercase.
		{art, []string{"Acme.Theme-Pro", "acme.theme-pro"}},
		// Already lowercase: one query is enough.
		{adapter.ArtifactInput{PURL: "pkg:vscode-extension/acme/theme-pro@1.0.2"}, []string{"acme.theme-pro"}},
	} {
		names = nil
		if _, err := a.Evaluate(context.Background(), adapter.EvaluationRequest{
			Artifact:              tc.artifact,
			RequestedCapabilities: []adapter.Capability{adapter.CapabilityThreats},
		}); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(names, tc.want) {
			t.Fatalf("queried names = %v, want %v", names, tc.want)
		}
	}
}
