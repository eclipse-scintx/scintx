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
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	handler := auth.Middleware("secret-gateway-token", inner)

	const submissionPath = "/v1/submissions/123"
	tests := []struct {
		name          string
		path          string
		authorization string // No header is sent when this is empty.
		want          int
	}{
		{"health probe needs no token", "/healthz", "", http.StatusOK},
		{"missing token", submissionPath, "", http.StatusUnauthorized},
		{"wrong token, shorter", submissionPath, "Bearer short", http.StatusUnauthorized},
		{"wrong token, same length", submissionPath, "Bearer secret-gateway-tokeX", http.StatusUnauthorized},
		// The scheme name is case-insensitive (RFC 7235, section 2.1).
		{"lower-case scheme", submissionPath, "bearer secret-gateway-token", http.StatusOK},
		{"upper-case scheme", submissionPath, "BEARER secret-gateway-token", http.StatusOK},
		{"mixed-case scheme", submissionPath, "BeArEr secret-gateway-token", http.StatusOK},
		{"other scheme", submissionPath, "Basic secret-gateway-token", http.StatusUnauthorized},
		{"scheme without token", submissionPath, "Bearer", http.StatusUnauthorized},
		{"scheme that only starts with Bearer", submissionPath, "Bearertoken secret-gateway-token", http.StatusUnauthorized},
		{"valid token", submissionPath, "Bearer secret-gateway-token", http.StatusOK},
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
