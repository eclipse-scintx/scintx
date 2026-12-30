// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/eclipse-scintx/scintx/adapter/ossindex"
	"github.com/eclipse-scintx/scintx/adapter/osv"
	"github.com/eclipse-scintx/scintx/api"
	"github.com/eclipse-scintx/scintx/internal/blob/blobtest"
	"github.com/eclipse-scintx/scintx/internal/config"
	"github.com/eclipse-scintx/scintx/internal/gateway"
	"github.com/eclipse-scintx/scintx/internal/policy"
	"github.com/eclipse-scintx/scintx/internal/server"
)

// These tests check the bytes a client receives against schema/. Every other
// test decodes a response into the Go struct that wrote it, so a renamed JSON
// field would pass there.

// schemaSet checks values against the files in schema/. It knows only the
// keywords those files use, and fails on any other, so a schema can never ask
// for something that is silently skipped.
type schemaSet map[string]map[string]any

func loadSchemas(t *testing.T) schemaSet {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("..", "..", "schema", "*.schema.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no schemas found: %v", err)
	}
	set := schemaSet{}
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		set[filepath.Base(file)] = doc
	}
	return set
}

// check returns every way in which v breaks the schema s of the given file.
func (set schemaSet) check(file string, s map[string]any, v any, path string) []string {
	var errs []string
	fail := func(format string, args ...any) {
		errs = append(errs, path+": "+fmt.Sprintf(format, args...))
	}
	object, isObject := v.(map[string]any)
	array, isArray := v.([]any)
	text, isText := v.(string)
	number, isNumber := v.(float64)
	props, _ := s["properties"].(map[string]any)
	sub := func(schema, value any, at string) []string {
		return set.check(file, schema.(map[string]any), value, at)
	}
	matching := func(schemas any) int {
		n := 0
		for _, alt := range schemas.([]any) {
			if len(sub(alt, v, path)) == 0 {
				n++
			}
		}
		return n
	}

	for keyword, want := range s {
		switch keyword {
		case "$schema", "$id", "$defs", "title", "description":
		case "$ref":
			target := want.(string)
			if name, ok := strings.CutPrefix(target, "#/$defs/"); ok {
				def := set[file]["$defs"].(map[string]any)[name].(map[string]any)
				errs = append(errs, set.check(file, def, v, path)...)
				continue
			}
			doc, ok := set[target]
			if !ok {
				fail("unknown $ref %q", target)
				continue
			}
			errs = append(errs, set.check(target, doc, v, path)...)
		case "type":
			names, many := want.([]any)
			if !many {
				names = []any{want}
			}
			if !slices.ContainsFunc(names, func(n any) bool { return hasType(v, n.(string)) }) {
				fail("got %T, want type %v", v, want)
			}
		case "const":
			if v != want {
				fail("got %v, want %v", v, want)
			}
		case "enum":
			if !slices.Contains(want.([]any), v) {
				fail("%v is not one of %v", v, want)
			}
		case "required":
			for _, name := range want.([]any) {
				if _, ok := object[name.(string)]; isObject && !ok {
					fail("missing %q", name)
				}
			}
		case "dependentRequired":
			for name, needs := range want.(map[string]any) {
				if _, ok := object[name]; !ok {
					continue
				}
				for _, other := range needs.([]any) {
					if _, ok := object[other.(string)]; !ok {
						fail("%q needs %q", name, other)
					}
				}
			}
		case "properties":
			for name, schema := range props {
				if value, ok := object[name]; ok {
					errs = append(errs, sub(schema, value, path+"."+name)...)
				}
			}
		case "additionalProperties":
			for name, value := range object {
				if _, known := props[name]; known {
					continue
				}
				if allowed, isBool := want.(bool); isBool {
					if !allowed {
						fail("unexpected field %q", name)
					}
					continue
				}
				errs = append(errs, sub(want, value, path+"."+name)...)
			}
		case "propertyNames":
			for name := range object {
				errs = append(errs, sub(want, name, path+" key "+name)...)
			}
		case "items":
			for i, value := range array {
				errs = append(errs, sub(want, value, fmt.Sprintf("%s[%d]", path, i))...)
			}
		case "uniqueItems":
			seen := map[string]bool{}
			for _, value := range array {
				key, _ := json.Marshal(value)
				if seen[string(key)] {
					fail("repeated item %s", key)
				}
				seen[string(key)] = true
			}
		case "minItems":
			if isArray && float64(len(array)) < want.(float64) {
				fail("only %d items", len(array))
			}
		case "minProperties":
			if isObject && float64(len(object)) < want.(float64) {
				fail("only %d fields", len(object))
			}
		case "maxProperties":
			if isObject && float64(len(object)) > want.(float64) {
				fail("%d fields are too many", len(object))
			}
		case "minLength":
			if isText && float64(len([]rune(text))) < want.(float64) {
				fail("%q is too short", text)
			}
		case "pattern":
			if isText && !regexp.MustCompile(want.(string)).MatchString(text) {
				fail("%q does not match %s", text, want)
			}
		case "format":
			if _, err := time.Parse(time.RFC3339Nano, text); want == "date-time" && isText && err != nil {
				fail("%q is not a date-time", text)
			}
		case "minimum":
			if isNumber && number < want.(float64) {
				fail("%v is below %v", number, want)
			}
		case "maximum":
			if isNumber && number > want.(float64) {
				fail("%v is above %v", number, want)
			}
		case "not":
			if len(sub(want, v, path)) == 0 {
				fail("matches a schema it must not match")
			}
		case "oneOf":
			if n := matching(want); n != 1 {
				fail("matches %d of the oneOf schemas, want 1", n)
			}
		case "anyOf":
			if matching(want) == 0 {
				fail("matches none of the anyOf schemas")
			}
		default:
			fail("the checker does not know the schema keyword %q", keyword)
		}
	}
	return errs
}

func hasType(v any, name string) bool {
	switch name {
	case "null":
		return v == nil
	case "integer":
		n, ok := v.(float64)
		return ok && n == float64(int64(n))
	}
	switch v.(type) {
	case map[string]any:
		return name == "object"
	case []any:
		return name == "array"
	case string:
		return name == "string"
	case bool:
		return name == "boolean"
	case float64:
		return name == "number"
	}
	return false
}

const contractPolicyYAML = `schemaVersion: "1"
id: only-ossindex
name: Only OSS Index
version: 1.0.0
capabilities: [vulnerabilities]
violations:
  critical:
    description: Critical finding
    when: vulnerabilities.findings.any(f => f.severity == "critical")
evaluationDeadline: 30s
providers:
  allowlist: [ossindex, not-installed]
`

// TestResponsesMatchThePublishedSchemas reads every kind of response over HTTP
// and checks the raw JSON.
func TestResponsesMatchThePublishedSchemas(t *testing.T) {
	schemas := loadSchemas(t)
	policies := t.TempDir()
	if err := os.WriteFile(filepath.Join(policies, "only-ossindex.yaml"), []byte(contractPolicyYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cat, err := policy.LoadCatalog(policies, "")
	if err != nil {
		t.Fatal(err)
	}
	hold := make(chan struct{})
	start := func(upstream http.Handler) string {
		provider := httptest.NewServer(upstream)
		t.Cleanup(provider.Close)
		cfg := config.Default()
		store := gateway.NewMemoryStore()
		orch := gateway.NewOrchestratorWithAdapters(cfg, store, blobtest.Open(t), cat,
			osv.NewAdapter(osv.Config{BaseURL: provider.URL}, provider.Client()),
			ossindex.NewAdapter(ossindex.Config{BaseURL: provider.URL, Token: "e2e-pat"}, provider.Client()))
		gw := httptest.NewServer(server.New(cfg, store, orch).Routes())
		t.Cleanup(func() { gw.Close(); orch.Shutdown() })
		return gw.URL
	}
	working := start(NewFixtureHandler())
	failing := start(failScanRequests(NewFixtureHandler(), false, true))
	held := start(holdScanRequests(NewFixtureHandler(), hold))
	t.Cleanup(func() { close(hold) }) // Runs before the held gateway stops.

	// read sends one request and checks the body. It returns the decoded body.
	read := func(t *testing.T, method, url, contentType, body string, wantStatus int, schema string) map[string]any {
		t.Helper()
		req, err := http.NewRequest(method, url, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", contentType)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != wantStatus {
			t.Fatalf("%s %s: got %d, want %d: %s", method, url, resp.StatusCode, wantStatus, raw)
		}
		var got map[string]any
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		wantType := "application/json"
		if schema == "problem-details.schema.json" {
			wantType = "application/problem+json"
			// This schema allows more fields, so name the ones we send.
			if keys := slices.Sorted(maps.Keys(got)); !slices.Equal(keys, []string{"detail", "status", "title", "type"}) {
				t.Errorf("problem has fields %v", keys)
			}
		}
		if ct := resp.Header.Get("Content-Type"); ct != wantType {
			t.Errorf("%s %s: Content-Type %q, want %q", method, url, ct, wantType)
		}
		for _, problem := range schemas.check(schema, schemas[schema], got, "$") {
			t.Errorf("%s %s: %s", method, url, problem)
		}
		if t.Failed() {
			t.FailNow() // Every later response would repeat the mistake.
		}
		return got
	}

	var form bytes.Buffer
	mw := multipart.NewWriter(&form)
	part, err := mw.CreateFormFile("content", "express.tgz")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = part.Write([]byte("sample-package-bytes"))
	_ = mw.Close()

	const jsonType = "application/json"
	purl := func(p string) string { return `{"artifact":{"purl":"` + p + `"}}` }
	for _, tc := range []struct {
		name, gateway, contentType, body, wantStatus string
	}{
		{"finding with review", working, jsonType, purl(lodashPURL), "completed"},
		{"critical finding", working, jsonType, purl(log4jPURL), "completed"},
		{"malware", working, jsonType, purl(vscodeExtensionPURL), "completed"},
		{"clean, spelled differently", working, jsonType, purl("PKG:npm/lodash@4.18.0"), "completed"},
		{"refused by one provider", working, jsonType, purl("pkg:rpm/rocky-linux/openssl@3.0.7-1.el9?epoch=1"), "partial"},
		{"one provider down", failing, jsonType, purl(lodashPURL), "partial"},
		{"digest", working, jsonType, `{"artifact":{"digest":{"algorithm":"sha256","value":"` + strings.Repeat("a", 64) + `"}}}`, "failed"},
		{"upload", working, mw.FormDataContentType(), form.String(), "failed"},
		{"policy with an allowlist", working, jsonType, `{"artifact":{"purl":"` + lodashPURL + `"},"policy":"only-ossindex"}`, "completed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			created := read(t, http.MethodPost, tc.gateway+submissionsPath, tc.contentType, tc.body, http.StatusAccepted, "submission.schema.json")
			url := fmt.Sprintf("%s%s/%v", tc.gateway, submissionsPath, created["id"])
			var done map[string]any
			deadline := time.Now().Add(workflowWaitTimeout)
			for done["status"] != tc.wantStatus {
				if time.Now().After(deadline) {
					t.Fatalf("status %v, want %q", done["status"], tc.wantStatus)
				}
				time.Sleep(5 * time.Millisecond)
				done = read(t, http.MethodGet, url, jsonType, "", http.StatusOK, "submission.schema.json")
			}
			for _, name := range []string{"aggregate", "policy"} {
				report := read(t, http.MethodGet, url+"/"+name+"-report", jsonType, "", http.StatusOK, name+"-report.schema.json")
				embedded, _ := json.Marshal(done[name+"Report"])
				if alone, _ := json.Marshal(report); !bytes.Equal(alone, embedded) {
					t.Errorf("%s report differs from the one inside the submission", name)
				}
			}
		})
	}

	t.Run("policy no longer loaded", func(t *testing.T) {
		store := gateway.NewMemoryStore()
		id := api.NewID("submission")
		if err := store.PutSubmission(t.Context(), api.Submission{
			SchemaVersion: api.SchemaVersionV1, ID: id, Status: api.SubmissionAccepted, AcceptedAt: time.Now().UTC(),
			Artifact: api.ArtifactInput{PURL: lodashPURL}, Policy: &api.PolicyReportRef{ID: "removed", Version: "1.0.0"},
		}); err != nil {
			t.Fatal(err)
		}
		cfg := config.Default()
		orch := gateway.NewOrchestratorWithExecutor(cfg, store, nil, succeedingHook)
		gw := httptest.NewServer(server.New(cfg, store, orch).Routes())
		t.Cleanup(func() { gw.Close(); orch.Shutdown() })
		orch.Wait()
		url := gw.URL + submissionsPath + "/" + id
		if done := read(t, http.MethodGet, url, jsonType, "", http.StatusOK, "submission.schema.json"); done["status"] != "failed" {
			t.Fatalf("status %v, want failed", done["status"])
		}
		for _, name := range []string{"aggregate", "policy"} {
			read(t, http.MethodGet, url+"/"+name+"-report", jsonType, "", http.StatusOK, name+"-report.schema.json")
		}
	})

	t.Run("problems", func(t *testing.T) {
		const problem = "problem-details.schema.json"
		created := read(t, http.MethodPost, held+submissionsPath, jsonType, purl(lodashPURL), http.StatusAccepted, "submission.schema.json")
		url := fmt.Sprintf("%s%s/%v", held, submissionsPath, created["id"])
		unknown := working + submissionsPath + "/submission-" + strings.Repeat("0", 32)
		for _, report := range []string{"/aggregate-report", "/policy-report"} {
			read(t, http.MethodGet, url+report, jsonType, "", http.StatusConflict, problem)
			read(t, http.MethodGet, unknown+report, jsonType, "", http.StatusNotFound, problem)
			read(t, http.MethodGet, working+submissionsPath+"/bad-id"+report, jsonType, "", http.StatusBadRequest, problem)
		}
		read(t, http.MethodGet, unknown, jsonType, "", http.StatusNotFound, problem)
		read(t, http.MethodPost, working+submissionsPath, jsonType, `{`, http.StatusBadRequest, problem)
		read(t, http.MethodPost, working+submissionsPath, jsonType, purl("not-a-purl"), http.StatusUnprocessableEntity, problem)
	})
}

// TestSchemaCheckerFindsMistakes makes sure the checker above can fail.
func TestSchemaCheckerFindsMistakes(t *testing.T) {
	schemas := loadSchemas(t)
	const valid = `{"schemaVersion":"1","id":"submission-00000000000000000000000000000000","status":"accepted","acceptedAt":"2026-01-01T00:00:00Z","artifact":{"purl":"pkg:npm/a@1.0.0"}}`
	check := func(body string) []string {
		var v any
		if err := json.Unmarshal([]byte(body), &v); err != nil {
			t.Fatal(err)
		}
		return schemas.check("submission.schema.json", schemas["submission.schema.json"], v, "$")
	}
	if errs := check(valid); len(errs) != 0 {
		t.Fatalf("valid submission refused: %v", errs)
	}
	for name, change := range map[string][2]string{
		"renamed field":          {`"status"`, `"state"`},
		"unknown field":          {`"schemaVersion"`, `"extra":1,"schemaVersion"`},
		"wrong type":             {`"accepted"`, `5`},
		"value not in the enum":  {`"accepted"`, `"done"`},
		"bad time":               {`2026-01-01T00:00:00Z`, `yesterday`},
		"bad id":                 {`submission-0`, `sub-0`},
		"nested mistake":         {`"purl":`, `"url":`},
		"reports before the end": {`"schemaVersion"`, `"policyVerdict":"satisfied","schemaVersion"`},
	} {
		if errs := check(strings.Replace(valid, change[0], change[1], 1)); len(errs) == 0 {
			t.Errorf("%s: not noticed", name)
		}
	}
	if errs := schemas.check("x", map[string]any{"maxLength": 1.0}, "ab", "$"); len(errs) == 0 {
		t.Error("an unknown schema keyword was skipped")
	}
}
