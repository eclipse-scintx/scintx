// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package server

import (
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/eclipse-scintx/scintx/api"
)

// These tests cover one rule: an artifact field that is SENT counts, even
// when its value is empty.
//
// The rule matters because an artifact must have exactly one of purl,
// digest, or content. A client that sends an empty purl AND a digest clearly
// meant to name a package, and something went wrong on its side (an unset
// variable, for example). Picking the digest would be a guess. The request
// must fail.
//
// The published schema (schema/artifact.schema.json) already says so: an
// artifact has exactly one property, and a purl is a non-empty string.

// validSHA256 is a well-formed digest value (64 hex characters).
var validSHA256 = strings.Repeat("a", 64)

// postJSON sends a JSON create request and returns the response.
func postJSON(handler http.Handler, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/v1/submissions", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestJSONRejectsEmptyArtifactFields(t *testing.T) {
	srv, orch := newTestServer(t)
	handler := srv.Routes()
	digest := `{"algorithm":"sha256","value":"` + validSHA256 + `"}`

	rejected := map[string]string{
		"empty purl next to a digest":      `{"artifact":{"purl":"","digest":` + digest + `}}`,
		"blank purl next to a digest":      `{"artifact":{"purl":"  ","digest":` + digest + `}}`,
		"null purl next to a digest":       `{"artifact":{"purl":null,"digest":` + digest + `}}`,
		"null digest next to a purl":       `{"artifact":{"purl":"pkg:npm/x@1.0.0","digest":null}}`,
		"null contentMeta next to a purl":  `{"artifact":{"purl":"pkg:npm/x@1.0.0","contentMeta":null}}`,
		"empty purl alone":                 `{"artifact":{"purl":""}}`,
		"null purl alone":                  `{"artifact":{"purl":null}}`,
		"null digest alone":                `{"artifact":{"digest":null}}`,
		"empty digest object next to purl": `{"artifact":{"purl":"pkg:npm/x@1.0.0","digest":{}}}`,
		"null artifact":                    `{"artifact":null}`,
		"no artifact":                      `{}`,
		"empty policy":                     `{"artifact":{"purl":"pkg:npm/x@1.0.0"},"policy":""}`,
		// Go matches JSON keys without regard to case, so this is "policy" too.
		"empty policy in other case": `{"artifact":{"purl":"pkg:npm/x@1.0.0"},"Policy":""}`,
	}
	for name, body := range rejected {
		if rec := postJSON(handler, body); rec.Code != http.StatusUnprocessableEntity {
			t.Errorf("%s: expected 422, got %d: %s", name, rec.Code, rec.Body.String())
		}
	}

	// The rule must not reject good requests. One field, with a value.
	accepted := map[string]string{
		"purl only":   `{"artifact":{"purl":"pkg:npm/x@1.0.0"}}`,
		"digest only": `{"artifact":{"digest":` + digest + `}}`,
	}
	for name, body := range accepted {
		if rec := postJSON(handler, body); rec.Code != http.StatusAccepted {
			t.Errorf("%s: expected 202, got %d: %s", name, rec.Code, rec.Body.String())
		}
	}
	orch.Wait()
}

func TestMultipartRejectsEmptyPurl(t *testing.T) {
	srv, orch := newTestServer(t)
	handler := srv.Routes()
	file := func(mw *multipart.Writer) {
		fw, err := mw.CreateFormFile("content", "express.tgz")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fw.Write([]byte("sample-package-bytes"))
	}

	rejected := map[string]func(*multipart.Writer){
		"empty purl next to a digest": func(mw *multipart.Writer) {
			_ = mw.WriteField("purl", "")
			_ = mw.WriteField("digest", "sha256:"+validSHA256)
		},
		"blank purl next to a digest": func(mw *multipart.Writer) {
			_ = mw.WriteField("purl", "   ")
			_ = mw.WriteField("digest", "sha256:"+validSHA256)
		},
		"empty purl next to a file": func(mw *multipart.Writer) {
			_ = mw.WriteField("purl", "")
			file(mw)
		},
		"empty purl alone": func(mw *multipart.Writer) { _ = mw.WriteField("purl", "") },
	}
	for name, build := range rejected {
		if rec := postMultipart(t, handler, "/v1/submissions", build); rec.Code != http.StatusUnprocessableEntity {
			t.Errorf("%s: expected 422, got %d: %s", name, rec.Code, rec.Body.String())
		}
	}

	// The rule must not reject good requests.
	accepted := map[string]func(*multipart.Writer){
		"digest only": func(mw *multipart.Writer) { _ = mw.WriteField("digest", "sha256:"+validSHA256) },
		"file only":   file,
	}
	for name, build := range accepted {
		if rec := postMultipart(t, handler, "/v1/submissions", build); rec.Code != http.StatusAccepted {
			t.Errorf("%s: expected 202, got %d: %s", name, rec.Code, rec.Body.String())
		}
	}
	orch.Wait()
}

// A repeated field has no clear value, so the request must fail, as it does
// for multipart. Go matches keys without regard to case, so the check must too.
func TestJSONRejectsDuplicateFields(t *testing.T) {
	srv, _ := newTestServer(t)
	handler := srv.Routes()
	for name, body := range map[string]string{
		"purl twice":          `{"artifact":{"purl":"pkg:npm/a@1.0.0","purl":"pkg:npm/b@1.0.0"}}`,
		"purl in two cases":   `{"artifact":{"purl":"pkg:npm/a@1.0.0","PURL":"pkg:npm/b@1.0.0"}}`,
		"policy in two cases": `{"artifact":{"purl":"pkg:npm/a@1.0.0"},"policy":"x","Policy":"baseline-security"}`,
		"digest value twice":  `{"artifact":{"purl":"pkg:npm/a@1.0.0","digest":{"algorithm":"sha256","value":"a","value":"b"}}}`,
		// Go's decoder also takes the long s (U+017F) for an s.
		"digest with a folded letter": `{"artifact":{"digest":{"algorithm":"sha256","value":"` + validSHA256 + `"},"dige\u017ft":{"algorithm":"sha256","value":"` + validSHA256 + `"}}}`,
		"artifact twice":              `{"artifact":{"purl":"pkg:npm/a@1.0.0"},"artifact":{"purl":"pkg:npm/b@1.0.0"}}`,
		"null artifact at the end":    `{"artifact":{"purl":"","digest":{"algorithm":"sha256","value":"` + validSHA256 + `"}},"artifact":null}`,
	} {
		rec := postJSON(handler, body)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "duplicate field") {
			t.Errorf("%s: expected 400 duplicate field, got %d: %s", name, rec.Code, rec.Body.String())
		}
	}
}

// An error may quote client input, but it must not send a huge value back.
func TestProblemDetailIsBounded(t *testing.T) {
	srv, _ := newTestServer(t)
	handler := srv.Routes()
	// A multi-byte character, so a cut in the middle of one would show.
	long := strings.Repeat("\u00e9", 100_000)
	for name, body := range map[string]string{
		"purl":             `{"artifact":{"purl":"` + long + `"}}`,
		"digest algorithm": `{"artifact":{"digest":{"algorithm":"` + long + `","value":"aa"}}}`,
		"unknown field":    `{"` + long + `":1}`,
		// One byte more, so that one of the two cuts splits a character.
		"unknown field, shifted": `{"a` + long + `":1}`,
	} {
		rec := postJSON(handler, body)
		if rec.Code < 400 || rec.Code >= 500 || rec.Body.Len() > 4096 {
			t.Errorf("%s: expected a short 4xx, got %d with %d bytes", name, rec.Code, rec.Body.Len())
		}
		if strings.HasPrefix(name, "unknown field") && (rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "unknown field")) {
			t.Errorf("%s: expected 400 unknown field, got %d", name, rec.Code)
		}
		var problem api.ProblemDetails
		if err := json.Unmarshal(rec.Body.Bytes(), &problem); err != nil {
			t.Fatal(err)
		}
		if strings.ContainsRune(problem.Detail, '\uFFFD') {
			t.Errorf("%s: the cut split a character: %q", name, problem.Detail)
		}
	}
	rec := postMultipart(t, handler, "/v1/submissions", func(mw *multipart.Writer) { _ = mw.WriteField(long, "1") })
	if rec.Code != http.StatusBadRequest || rec.Body.Len() > 4096 {
		t.Errorf("multipart field: expected a short 400, got %d with %d bytes", rec.Code, rec.Body.Len())
	}
}
