// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package api_test

import (
	"encoding/json"
	"maps"
	"os"
	"testing"

	"github.com/eclipse-scintx/scintx/api"
)

// This test runs the official Package URL test vectors (#96).
//
// It reads the real vectors, copied unchanged from package-url/purl-spec
// (see testdata/purl-spec/README.md). SCINTX makes no exceptions to the
// specification.

// specVector is one official test vector. Input and ExpectedOutput are a
// string or a component object, depending on TestType.
type specVector struct {
	Description     string          `json:"description"`
	TestGroup       string          `json:"test_group"`
	TestType        string          `json:"test_type"`
	Input           json.RawMessage `json:"input"`
	ExpectedOutput  json.RawMessage `json:"expected_output"`
	ExpectedFailure bool            `json:"expected_failure"`
	File            string          `json:"file"`
}

// key identifies the vector in upstreamVectorErrors.
func (v specVector) key() string {
	return v.File + " " + v.TestType + " " + string(v.Input)
}

// minOfficialVectors guards against a truncated or emptied data file. The
// official set is at least this large.
const minOfficialVectors = 590

// specComponents is the component object of a vector. Values are plain text
// (not percent-encoded). A missing component is JSON null.
type specComponents struct {
	Type       string            `json:"type"`
	Namespace  string            `json:"namespace"`
	Name       string            `json:"name"`
	Version    string            `json:"version"`
	Qualifiers map[string]string `json:"qualifiers"`
	Subpath    string            `json:"subpath"`
}

// componentsOf reads the plain components back out of a parsed PURL.
func componentsOf(p *api.ParsedPurl) specComponents {
	got := specComponents{
		Type: p.Type, Namespace: p.DecodedNamespace(), Name: p.DecodedName(),
		Version: p.DecodedVersion(), Subpath: p.DecodedSubpath(),
		Qualifiers: map[string]string{},
	}
	for k := range p.Qualifiers {
		got.Qualifiers[k] = p.DecodedQualifier(k)
	}
	return got
}

func sameComponents(a, b specComponents) bool {
	return a.Type == b.Type && a.Namespace == b.Namespace && a.Name == b.Name &&
		a.Version == b.Version && a.Subpath == b.Subpath &&
		(len(a.Qualifiers)+len(b.Qualifiers) == 0 || maps.Equal(a.Qualifiers, b.Qualifiers))
}

// runSpecVector runs one vector. It returns what SCINTX produced, as JSON
// text for a clear failure message, and whether SCINTX reported an error.
func runSpecVector(t *testing.T, v specVector) (got any, want any, failed bool) {
	t.Helper()
	switch v.TestType {
	case "parse":
		// String in, components out.
		var input string
		var wantC specComponents
		mustUnmarshal(t, v.Input, &input)
		mustUnmarshal(t, v.ExpectedOutput, &wantC)
		p, err := api.ParsePurl(input)
		if err != nil {
			return err.Error(), wantC, true
		}
		return componentsOf(p), wantC, false
	case "validate":
		// String in, canonical string out.
		var input, wantS string
		mustUnmarshal(t, v.Input, &input)
		mustUnmarshal(t, v.ExpectedOutput, &wantS)
		p, err := api.ParsePurl(input)
		if err != nil {
			return err.Error(), wantS, true
		}
		return p.String(), wantS, false
	case "build":
		// Components in, canonical string out.
		var in specComponents
		var wantS string
		mustUnmarshal(t, v.Input, &in)
		mustUnmarshal(t, v.ExpectedOutput, &wantS)
		p, err := api.BuildPurl(api.PurlComponents{
			Type: in.Type, Namespace: in.Namespace, Name: in.Name,
			Version: in.Version, Qualifiers: in.Qualifiers, Subpath: in.Subpath,
		})
		if err != nil {
			return err.Error(), wantS, true
		}
		return p.String(), wantS, false
	}
	t.Fatalf("unknown test_type %q in %s", v.TestType, v.File)
	return nil, nil, false
}

// mustUnmarshal reads raw into out. JSON null (or no value) leaves out empty.
func mustUnmarshal(t *testing.T, raw json.RawMessage, out any) {
	t.Helper()
	if len(raw) == 0 {
		return
	}
	if err := json.Unmarshal(raw, out); err != nil {
		t.Fatalf("bad vector value %s: %v", raw, err)
	}
}

// TestPurlSpecOfficialVectors runs every official vector: parse, validate
// (round trip), and build, for the core specification and for every
// registered type. The only vectors not checked are the upstream errors
// listed in upstreamVectorErrors.
func TestPurlSpecOfficialVectors(t *testing.T) {
	data, err := os.ReadFile("testdata/purl-spec/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []specVector
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) < minOfficialVectors {
		t.Fatalf("only %d vectors loaded, want the full official set", len(vectors))
	}

	skipped := map[string]bool{}
	defer func() {
		for key := range upstreamVectorErrors {
			if !skipped[key] {
				t.Errorf("upstreamVectorErrors entry matches no vector, remove or fix it: %s", key)
			}
		}
	}()

	for _, v := range vectors {
		if key := v.key(); upstreamVectorErrors[key] != "" {
			skipped[key] = true
			continue
		}
		got, want, failed := runSpecVector(t, v)
		where := v.File + " [" + v.TestType + "] " + v.Description + " input=" + string(v.Input)
		switch {
		case v.ExpectedFailure && !failed:
			t.Errorf("%s: expected an error, got %+v", where, got)
		case v.ExpectedFailure:
			// Refused, as the vector demands.
		case failed:
			t.Errorf("%s: unexpected error: %v", where, got)
		default:
			gotC, isC := got.(specComponents)
			if (isC && !sameComponents(gotC, want.(specComponents))) || (!isC && got != want) {
				t.Errorf("%s:\n  got  %+v\n  want %+v", where, got, want)
			}
			// A canonical PURL must stay the same when it is parsed again.
			// The gateway relies on this: it stores the canonical string
			// and adapters parse it a second time.
			if canonical, isString := got.(string); isString {
				if again, err := api.CanonicalPurl(canonical); err != nil || again != canonical {
					t.Errorf("%s: canonical form is not stable: %q -> %q (err %v)", where, canonical, again, err)
				}
			}
		}
	}
}
