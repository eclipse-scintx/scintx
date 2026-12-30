// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package adapter

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"
)

type timeoutNetError struct{}

func (timeoutNetError) Error() string   { return "i/o timeout" }
func (timeoutNetError) Timeout() bool   { return true }
func (timeoutNetError) Temporary() bool { return true }

func TestAdapterErrorFormattingAndUnwrap(t *testing.T) {
	cause := errors.New("socket reset by peer")
	err := &AdapterError{
		Code:      ErrUpstreamUnavailable,
		Message:   "failed to reach provider",
		Retryable: true,
		Cause:     cause,
	}

	want := "upstream_unavailable: failed to reach provider"
	if got := err.Error(); got != want {
		t.Fatalf("Error() = %q, want %q", got, want)
	}
	if !errors.Is(err, cause) {
		t.Fatal("expected errors.Is(err, cause) to be true")
	}

	var nilErr *AdapterError
	if nilErr.Error() != "" {
		t.Fatalf("nil AdapterError.Error() = %q, want empty", nilErr.Error())
	}
	if nilErr.Unwrap() != nil {
		t.Fatalf("nil AdapterError.Unwrap() = %v, want nil", nilErr.Unwrap())
	}
}

func TestValidateBaseURL(t *testing.T) {
	if _, ok := ValidateBaseURL("OSV", "https://api.osv.dev"); !ok {
		t.Fatal("expected valid https base URL")
	}
	for _, bad := range []string{"://bad", "ftp://api.osv.dev", "http://", ""} {
		if st, ok := ValidateBaseURL("OSV", bad); ok || st.State != StateUnconfigured || st.Reasons[0] != ReasonInvalidConfiguration {
			t.Fatalf("ValidateBaseURL(%q) = (%+v, %v), want unconfigured", bad, st, ok)
		}
	}
}

func TestAvailabilityFromHTTPStatus(t *testing.T) {
	if st := AvailabilityFromHTTPStatus("OSV", http.StatusOK); st.State != StateReady || !st.Available {
		t.Fatalf("expected StateReady on 200, got %+v", st)
	}
	for _, code := range []int{http.StatusUnauthorized, http.StatusPaymentRequired, http.StatusForbidden} {
		if st := AvailabilityFromHTTPStatus("OSV", code); st.State != StateUnreachable || st.Available || st.Reasons[0] != ReasonAuthenticationFailed {
			t.Fatalf("HTTP %d: expected ReasonAuthenticationFailed, got %+v", code, st)
		}
	}
	if st := AvailabilityFromHTTPStatus("OSV", http.StatusTooManyRequests); st.State != StateDegraded || !st.Available || st.Reasons[0] != ReasonRateLimited {
		t.Fatalf("expected StateDegraded on 429, got %+v", st)
	}
	if st := AvailabilityFromHTTPStatus("OSV", http.StatusBadGateway); st.State != StateUnreachable || st.Reasons[0] != ReasonUpstreamUnreachable {
		t.Fatalf("expected ReasonUpstreamUnreachable on 502, got %+v", st)
	}
}

// TestClassifyHTTPStatusError checks the error code and the retry flag of
// each class of upstream HTTP status (#97).
func TestClassifyHTTPStatusError(t *testing.T) {
	for _, tc := range []struct {
		status int
		code   ErrorCode
		retry  bool
	}{
		{http.StatusUnauthorized, ErrAuthFailed, false},
		{http.StatusPaymentRequired, ErrAuthFailed, false},
		{http.StatusForbidden, ErrAuthFailed, false},
		{http.StatusTooManyRequests, ErrRateLimited, true},
		{http.StatusBadRequest, ErrUpstreamUnavailable, false},
		{http.StatusNotFound, ErrUpstreamUnavailable, false},
		{http.StatusInternalServerError, ErrUpstreamUnavailable, true},
		{http.StatusBadGateway, ErrUpstreamUnavailable, true},
		{http.StatusServiceUnavailable, ErrUpstreamUnavailable, true},
	} {
		ae := ClassifyHTTPStatusError("OSV", "/v1/query", tc.status, nil)
		if ae.Code != tc.code || ae.Retryable != tc.retry || ae.RetryAfter != 0 {
			t.Fatalf("HTTP %d: got (%s, retry=%v, retryAfter=%s), want (%s, retry=%v, 0)", tc.status, ae.Code, ae.Retryable, ae.RetryAfter, tc.code, tc.retry)
		}
	}

	now := time.Date(2026, 11, 30, 12, 0, 0, 800_000_000, time.UTC)
	date60 := now.Add(60 * time.Second).UTC().Format(http.TimeFormat)
	for name, val := range map[string]string{"seconds": "60", "http-date": date60} {
		if got := ParseRetryAfter(val, now); got != 60*time.Second {
			t.Fatalf("ParseRetryAfter(%s=%q) = %s, want 60s", name, val, got)
		}
	}
	for _, bad := range []string{"", "0", "-5", "not-a-date", now.Add(-10 * time.Second).UTC().Format(http.TimeFormat)} {
		if got := ParseRetryAfter(bad, now); got != 0 {
			t.Fatalf("ParseRetryAfter(%q) = %s, want 0", bad, got)
		}
	}
	hdr := http.Header{"Retry-After": []string{"60"}}
	if ae := ClassifyHTTPStatusError("OSV", "/v1/query", http.StatusTooManyRequests, hdr); ae.RetryAfter != 60*time.Second {
		t.Fatalf("expected 60s RetryAfter on 429, got %s", ae.RetryAfter)
	}
	if ae := ClassifyHTTPStatusError("OSV", "/v1/query", http.StatusBadRequest, hdr); ae.RetryAfter != 0 {
		t.Fatalf("expected 0 RetryAfter on non-retryable 400, got %s", ae.RetryAfter)
	}
}

// TestClassifyTransportError checks that a timeout and a connection error
// get different error codes (#97).
func TestClassifyTransportError(t *testing.T) {
	if ae := ClassifyTransportError("OSV", "/v1/query", context.DeadlineExceeded); ae.Code != ErrTimeout || !ae.Retryable {
		t.Fatalf("expected retryable ErrTimeout on DeadlineExceeded, got %+v", ae)
	}
	if ae := ClassifyTransportError("OSV", "/v1/query", timeoutNetError{}); ae.Code != ErrTimeout || !ae.Retryable {
		t.Fatalf("expected retryable ErrTimeout on net.Error timeout, got %+v", ae)
	}
	if ae := ClassifyTransportError("OSV", "/v1/query", errors.New("connection refused")); ae.Code != ErrUpstreamUnavailable || !ae.Retryable {
		t.Fatalf("expected retryable ErrUpstreamUnavailable on connection error, got %+v", ae)
	}
}

func TestReportConstructors(t *testing.T) {
	capRep := NewCompletedCapabilityReport(CheckKnownVulnerabilities, nil)
	if capRep.Status != CapabilityStatusCompleted || capRep.Checks[CheckKnownVulnerabilities].Findings == nil {
		t.Fatalf("expected completed capability report with non-nil findings slice, got %+v", capRep)
	}
	desc := AdapterDescriptor{
		Slug: "osv", AdapterVersion: "0.1.0",
		Capabilities: map[Capability]CapabilityDescriptor{CapabilityVulnerabilities: {Checks: []Check{CheckKnownVulnerabilities}}},
	}
	errRep := NewErroredProviderReport(desc, "run-1", nil)
	if errRep.Capabilities[CapabilityVulnerabilities].Status != CapabilityStatusErrored ||
		errRep.Capabilities[CapabilityVulnerabilities].Checks[CheckKnownVulnerabilities].Error.Code != ErrUpstreamUnavailable {
		t.Fatalf("unexpected fallback errored report: %+v", errRep)
	}
}

// Versions of real releases that look a little like a wildcard or a name.
func TestUnusualExactVersionsAreAccepted(t *testing.T) {
	for _, purl := range []string{
		"pkg:cargo/v8@v8",
		"pkg:maven/com.example/lib@7.x-1.0",
		"pkg:maven/com.example/lib@1.0.xerces2",
		"pkg:maven/com.example/lib@Finchley.SR2",
		// Both are on Maven Central.
		"pkg:maven/org.springframework.cloud/spring-cloud-dependencies@Finchley.RELEASE",
		"pkg:maven/io.projectreactor/reactor-bom@Californium-RELEASE",
		"pkg:npm/lodash@4.17.21-next.0",
	} {
		if _, _, err := ValidateVersionedPURL("test", purl, []Ecosystem{EcosystemNPM, EcosystemMaven, EcosystemCargo}); err != nil {
			t.Errorf("%s: %v", purl, err)
		}
	}
}

func TestValidateVersionedPURL(t *testing.T) {
	supported := []Ecosystem{EcosystemNPM, EcosystemPyPI, EcosystemCargo, EcosystemMaven, EcosystemGolang, EcosystemRPM, EcosystemVSCodeExtension}

	for _, valid := range []string{
		"pkg:npm/lodash@4.17.20",
		"pkg:pypi/requests@2.31.0",
		"pkg:rpm/fedora/openssl@3.0.8~rc1",
		"pkg:golang/github.com/dgrijalva/jwt-go@v3.2.0+incompatible",
	} {
		if _, _, err := ValidateVersionedPURL("test", valid, supported); err != nil {
			t.Fatalf("expected %q to be valid, got %v", valid, err)
		}
	}

	cp, err := ParseVersionedPURL("test", "pkg:npm/%40angular/core@1.0.0?type=tgz&repository_url=https://registry.npmjs.org#dist", supported)
	if err != nil || cp.Namespace() != "@angular" || cp.Name() != "core" || cp.FullName() != "@angular/core" ||
		cp.Version() != "1.0.0" || cp.BaseCoordinate() != "pkg:npm/%40angular/core@1.0.0" ||
		!IsArtifactSelectionQualifier("type") || !IsDefaultRegistryURL(EcosystemNPM, cp.Qualifier(PURLQualifierRepositoryURL)) ||
		!MatchesPackageCoordinate(cp, "pkg:npm/%40angular/core", "") {
		t.Fatalf("unexpected CanonicalPURL inspection: cp=%+v err=%v", cp, err)
	}

	for _, invalid := range []string{
		"",
		"not-a-purl",
		"pkg:npm/lodash",
		"pkg:maven/commons-text@1.9",
		"pkg:rpm/openssl@3.0.8",
		"pkg:vscode-extension/trivy@1.8.12",
		"pkg:pypi/unexpected-ns/requests@2.31.0",
		"pkg:cargo/unexpected-ns/serde@1.0.0",
		"pkg:npm/lodash@^4.17.0",
		"pkg:npm/lodash@~4.17.0",
		"pkg:npm/lodash@>=4.0.0",
		"pkg:npm/lodash@%5B4.0.0%2C4.17.20%29",
		"pkg:npm/lodash@*",
		"pkg:npm/lodash@latest",
		"pkg:maven/org.apache.logging.log4j/log4j-core@RELEASE",
		"pkg:maven/org.apache.logging.log4j/log4j-core@latest.release",
		"pkg:npm/lodash@Master",
		"pkg:npm/lodash@x",
		"pkg:npm/lodash@4.x",
		"pkg:npm/lodash@4.X.1",
		"pkg:generic/foo@1.0.0",
	} {
		_, _, err := ValidateVersionedPURL("test", invalid, supported)
		var ae *AdapterError
		if !errors.As(err, &ae) || ae.Code != ErrUnsupportedInput || ae.Retryable {
			t.Fatalf("input %q: expected non-retryable ErrUnsupportedInput, got %v", invalid, err)
		}
	}
}
