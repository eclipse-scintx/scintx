// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package adapter

import (
	"net/url"
	"strings"
)

// RedactEndpoint returns rawURL in a form that is safe to store in
// ProviderReport.ResponseMetadata (#98).
// It keeps the scheme, host, and path. It drops the user info, the query, and
// the fragment.
//
// A base URL may carry credentials, for example
// "https://<user>:<token>@mirror.example/osv" or "...?api_key=secret".
// ValidateBaseURL accepts such URLs, and reports are returned to API clients,
// so the raw value must not be copied into a report.
// An unparsable URL yields "" so nothing is leaked by accident.
func RedactEndpoint(rawURL string) string {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
		return ""
	}
	safe := url.URL{Scheme: parsed.Scheme, Host: parsed.Host, Path: strings.TrimRight(parsed.Path, "/")}
	return safe.String()
}

// EndpointURL appends endpoint to the path of baseURL while keeping any query
// string on baseURL.
func EndpointURL(baseURL, endpoint string) string {
	parsed, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil {
		return baseURL + endpoint
	}
	ep, err := url.Parse(endpoint)
	if err != nil {
		return baseURL + endpoint
	}
	rawPath := strings.TrimRight(parsed.EscapedPath(), "/") + ep.EscapedPath()
	parsed.Path = strings.TrimRight(parsed.Path, "/") + ep.Path
	parsed.RawPath = ""
	if parsed.EscapedPath() != rawPath {
		parsed.RawPath = rawPath
	}
	parsed.Fragment = ""
	parsed.RawFragment = ""
	return parsed.String()
}
