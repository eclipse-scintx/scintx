// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0
package auth_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/eclipse-scintx/scintx/internal/auth"
)

func TestBearerAuthMiddleware(t *testing.T) {
	// A status that nothing else sends. A recorder reports 200 even when no
	// handler ran, so 200 would not show that the request got through.
	const passed = http.StatusTeapot
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(passed)
	})
	handler := auth.Middleware("secret-gateway-token", inner)

	const submissionPath = "/v1/submissions/123"
	tests := []struct {
		name          string
		path          string
		authorization string // No header is sent when this is empty.
		want          int
	}{
		{"health probe needs no token", "/healthz", "", passed},
		{"readiness probe needs no token", "/readyz", "", passed},
		{"missing token", submissionPath, "", http.StatusUnauthorized},
		{"wrong token, shorter", submissionPath, "Bearer short", http.StatusUnauthorized},
		{"wrong token, same length", submissionPath, "Bearer secret-gateway-tokeX", http.StatusUnauthorized},
		// The scheme name is case-insensitive (RFC 7235, section 2.1).
		{"lower-case scheme", submissionPath, "bearer secret-gateway-token", passed},
		{"upper-case scheme", submissionPath, "BEARER secret-gateway-token", passed},
		{"mixed-case scheme", submissionPath, "BeArEr secret-gateway-token", passed},
		{"other scheme", submissionPath, "Basic secret-gateway-token", http.StatusUnauthorized},
		{"scheme without token", submissionPath, "Bearer", http.StatusUnauthorized},
		{"scheme that only starts with Bearer", submissionPath, "Bearertoken secret-gateway-token", http.StatusUnauthorized},
		{"valid token", submissionPath, "Bearer secret-gateway-token", passed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tt.path, nil)
			if tt.authorization != "" {
				req.Header.Set("Authorization", tt.authorization)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != tt.want {
				t.Fatalf("GET %s with Authorization %q returned %d, want %d", tt.path, tt.authorization, rec.Code, tt.want)
			}
		})
	}
}

func TestNoTokenConfiguredLeavesAuthOff(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
	rec := httptest.NewRecorder()
	auth.Middleware("  ", inner).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/submissions/123", nil))
	if rec.Code != http.StatusTeapot {
		t.Fatalf("got %d, want the request to pass", rec.Code)
	}
}
