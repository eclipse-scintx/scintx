// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package osv

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/eclipse-scintx/scintx/adapter"
)

const (
	// queryEndpoint is the OSV HTTP v1 package query path.
	queryEndpoint = "/v1/query"

	// queryBatchEndpoint is the OSV HTTP v1 batch query path, used with an empty
	// queries array during CheckAvailability probes so no package is hardcoded.
	queryBatchEndpoint = "/v1/querybatch"

	// vulnsEndpointPrefix is the OSV HTTP v1 single-record retrieval path prefix.
	vulnsEndpointPrefix = "/v1/vulns/"

	// maxResponseBytes bounds the size of a single upstream OSV HTTP response body
	// (16 MiB) so a misbehaving server cannot exhaust gateway memory.
	maxResponseBytes = 16 * 1024 * 1024

	// maxQueryPages caps how many pagination tokens queryAllPages will follow for
	// a single package query so a cyclic token cannot loop forever.
	maxQueryPages = 50
)

// queryAllPages calls POST /v1/query and follows next_page_token until all
// matching vulnerability records and raw JSON pages are collected.
func (a *Adapter) queryAllPages(ctx context.Context, baseReq QueryRequest) ([]Vulnerability, []json.RawMessage, error) {
	var all []Vulnerability
	var pages []json.RawMessage
	pageToken := ""

	for pageNum := 0; pageNum < maxQueryPages; pageNum++ {
		baseReq.PageToken = pageToken
		reqBody, err := json.Marshal(baseReq)
		if err != nil {
			return nil, nil, &adapter.AdapterError{
				Code:    adapter.ErrMalformedResponse,
				Message: "failed to encode OSV query request",
				Cause:   err,
			}
		}
		rawBody, err := a.doJSONRequest(ctx, http.MethodPost, queryEndpoint, reqBody)
		if err != nil {
			return nil, nil, err
		}
		page, err := unmarshalQueryPage(rawBody)
		if err != nil {
			return nil, nil, err
		}
		all = append(all, page.Vulns...)
		pages = append(pages, json.RawMessage(rawBody))
		if page.NextPageToken == "" {
			return all, pages, nil
		}
		if page.NextPageToken == pageToken {
			return nil, nil, &adapter.AdapterError{
				Code:    adapter.ErrMalformedResponse,
				Message: "OSV /v1/query returned a repeating next_page_token",
			}
		}
		pageToken = page.NextPageToken
	}

	return nil, nil, &adapter.AdapterError{
		Code:    adapter.ErrMalformedResponse,
		Message: fmt.Sprintf("OSV /v1/query exceeded %d pagination pages", maxQueryPages),
	}
}

// GetVulnerability retrieves a complete OSV advisory record by ID from
// GET /v1/vulns/{id} (#94).
func (a *Adapter) GetVulnerability(ctx context.Context, id string) (Vulnerability, json.RawMessage, error) {
	trimmedID := strings.TrimSpace(id)
	if trimmedID == "" {
		return Vulnerability{}, nil, &adapter.AdapterError{
			Code:    adapter.ErrMalformedResponse,
			Message: "OSV vulnerability ID must not be empty",
		}
	}

	endpoint := vulnsEndpointPrefix + url.PathEscape(trimmedID)
	rawBody, err := a.doJSONRequest(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return Vulnerability{}, nil, err
	}

	var vuln Vulnerability
	if !isJSONObject(rawBody) {
		return Vulnerability{}, nil, &adapter.AdapterError{
			Code:    adapter.ErrMalformedResponse,
			Message: fmt.Sprintf("OSV %s response is not a JSON object", endpoint),
		}
	}
	if err := json.Unmarshal(rawBody, &vuln); err != nil {
		return Vulnerability{}, nil, &adapter.AdapterError{
			Code:    adapter.ErrMalformedResponse,
			Message: fmt.Sprintf("OSV %s response is not valid JSON", endpoint),
			Cause:   err,
		}
	}
	if strings.TrimSpace(vuln.ID) != trimmedID {
		return Vulnerability{}, nil, &adapter.AdapterError{
			Code:    adapter.ErrMalformedResponse,
			Message: fmt.Sprintf("OSV %s returned record id %q, want %q", endpoint, vuln.ID, trimmedID),
		}
	}
	return vuln, json.RawMessage(rawBody), nil
}

// unmarshalQueryPage decodes a POST /v1/query JSON response and rejects
// top-level JSON null, non-objects, and unexpected top-level keys (such as an
// error object returned with HTTP 200) so malformed responses cannot be
// mistaken for a clean package assessment (#94, #97).
func unmarshalQueryPage(rawBody []byte) (QueryResponse, error) {
	var rawMap map[string]json.RawMessage
	if !isJSONObject(rawBody) || json.Unmarshal(rawBody, &rawMap) != nil {
		return QueryResponse{}, &adapter.AdapterError{
			Code:    adapter.ErrMalformedResponse,
			Message: "OSV /v1/query response is not a valid JSON object",
		}
	}
	for k := range rawMap {
		if k != "vulns" && k != "next_page_token" {
			return QueryResponse{}, &adapter.AdapterError{
				Code:    adapter.ErrMalformedResponse,
				Message: fmt.Sprintf("OSV /v1/query response contains unexpected top-level field %q", k),
			}
		}
	}
	var page QueryResponse
	if err := json.Unmarshal(rawBody, &page); err != nil {
		return QueryResponse{}, &adapter.AdapterError{
			Code:    adapter.ErrMalformedResponse,
			Message: "OSV /v1/query response is not valid JSON",
			Cause:   err,
		}
	}
	return page, nil
}

func isJSONObject(rawBody []byte) bool {
	trimmed := bytes.TrimSpace(rawBody)
	return len(trimmed) >= 2 && trimmed[0] == '{' && trimmed[len(trimmed)-1] == '}'
}

// doJSONRequest executes one HTTP call against the configured OSV BaseURL and
// maps transport, timeout, auth, rate-limit, and status errors to *adapter.AdapterError.
func (a *Adapter) doJSONRequest(
	ctx context.Context,
	method string,
	endpoint string,
	reqBody []byte,
) ([]byte, error) {
	if a.cfg.RequireAuth && a.cfg.BearerToken == "" {
		return nil, &adapter.AdapterError{
			Code:      adapter.ErrAuthFailed,
			Message:   "OSV bearer token is required but not configured",
			Retryable: false,
		}
	}
	if st, ok := adapter.ValidateBaseURL("OSV", a.cfg.BaseURL); !ok {
		return nil, &adapter.AdapterError{
			Code:      adapter.ErrUpstreamUnavailable,
			Message:   st.Message,
			Retryable: false,
		}
	}

	var bodyReader io.Reader
	if reqBody != nil {
		bodyReader = bytes.NewReader(reqBody)
	}

	httpReq, err := http.NewRequestWithContext(ctx, method, a.cfg.BaseURL+endpoint, bodyReader)
	if err != nil {
		return nil, &adapter.AdapterError{
			Code:    adapter.ErrUpstreamUnavailable,
			Message: "failed to build OSV HTTP request",
			Cause:   err,
		}
	}
	if reqBody != nil {
		httpReq.Header.Set("Content-Type", "application/json")
	}
	httpReq.Header.Set("Accept", "application/json")
	if a.cfg.BearerToken != "" {
		httpReq.Header.Set("Authorization", "Bearer "+a.cfg.BearerToken)
	}

	resp, err := a.httpClient.Do(httpReq)
	if err != nil {
		return nil, adapter.ClassifyTransportError("OSV", endpoint, err)
	}
	rawBody, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	_ = resp.Body.Close()
	if readErr != nil {
		return nil, adapter.ClassifyTransportError("OSV", endpoint, readErr)
	}
	if len(rawBody) > maxResponseBytes {
		return nil, &adapter.AdapterError{
			Code:    adapter.ErrMalformedResponse,
			Message: "OSV response exceeded maximum allowed size",
		}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, adapter.ClassifyHTTPStatusError("OSV", endpoint, resp.StatusCode)
	}
	return rawBody, nil
}
