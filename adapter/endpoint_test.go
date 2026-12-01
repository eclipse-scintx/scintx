// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package adapter

import (
	"net/url"
	"strings"
	"testing"
)

// TestRedactEndpoint verifies that credentials in a provider base URL never
// reach the value stored in a report (#98).
func TestRedactEndpoint(t *testing.T) {
	for in, want := range map[string]string{
		"https://api.osv.dev":                            "https://api.osv.dev",
		"https://mirror.example:8443/osv":                "https://mirror.example:8443/osv",
		"https://" + "user:token@mirror.example/osv":     "https://mirror.example/osv",
		"https://mirror.example/osv?api_key=secret#frag": "https://mirror.example/osv",
		"https://mirror.example/osv/?api_key=secret":     "https://mirror.example/osv",
		" https://user@mirror.example ":                  "https://mirror.example",
		"ftp://" + "user:secret@mirror.example":          "",
		"://bad":                                         "",
		"":                                               "",
		"not a url":                                      "",
	} {
		if got := RedactEndpoint(in); got != want {
			t.Fatalf("RedactEndpoint(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestCredentialRedactionInValidationAndTransportErrors verifies that invalid
// base URLs and transport *url.Error failures never leak credentials (#98).
func TestCredentialRedactionInValidationAndTransportErrors(t *testing.T) {
	st, ok := ValidateBaseURL("OSV", "ftp://"+"user:super-secret@mirror.example/osv?token=abc")
	if ok || strings.Contains(st.Message, "super-secret") || strings.Contains(st.Message, "token=abc") {
		t.Fatalf("ValidateBaseURL leaked credentials in message: %+v", st)
	}

	rawErr := &url.Error{
		Op:  "Post",
		URL: "https://" + "user:super-secret@mirror.example/v1/query?api_key=secret123",
		Err: timeoutNetError{},
	}
	ae := ClassifyTransportError("OSV", "/v1/query", rawErr)
	if strings.Contains(ae.Error(), "super-secret") || strings.Contains(ae.Unwrap().Error(), "super-secret") ||
		strings.Contains(ae.Unwrap().Error(), "api_key=secret123") {
		t.Fatalf("ClassifyTransportError leaked credentials: err=%q cause=%q", ae.Error(), ae.Unwrap().Error())
	}
	if NewProviderReportID("osv", "") != "" {
		t.Fatalf("expected empty report ID when providerRunID is empty, got %q", NewProviderReportID("osv", ""))
	}
}

func TestEndpointURLPreservesQueryAndPath(t *testing.T) {
	for _, tc := range []struct {
		baseURL  string
		endpoint string
		want     string
	}{
		{"https://api.osv.dev", "/v1/query", "https://api.osv.dev/v1/query"},
		{"https://mirror.example/mirror", "/v1/query", "https://mirror.example/mirror/v1/query"},
		{"https://mirror.example/mirror?view=summary", "/v1/query", "https://mirror.example/mirror/v1/query?view=summary"},
		{"https://mirror.example/mirror/?view=summary#frag", "/v1/query", "https://mirror.example/mirror/v1/query?view=summary"},
		{"https://mirror.example/mirror?view=summary", "/api/v3/component-report", "https://mirror.example/mirror/api/v3/component-report?view=summary"},
		{"https://mirror.example/mirror?view=summary", "/v1/vulns/GHSA-1%2F2", "https://mirror.example/mirror/v1/vulns/GHSA-1%2F2?view=summary"},
	} {
		if got := EndpointURL(tc.baseURL, tc.endpoint); got != tc.want {
			t.Fatalf("EndpointURL(%q, %q) = %q, want %q", tc.baseURL, tc.endpoint, got, tc.want)
		}
	}
}
