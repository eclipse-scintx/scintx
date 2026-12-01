// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package osv

import (
	"bytes"
	"encoding/json"
	"fmt"

	"github.com/eclipse-scintx/scintx/adapter"
)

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

// isJSONObject reports whether rawBody is written as a JSON object: "{...}".
// json.Unmarshal alone does not tell, because it reads JSON null into a
// struct without an error.
func isJSONObject(rawBody []byte) bool {
	trimmed := bytes.TrimSpace(rawBody)
	return len(trimmed) >= 2 && trimmed[0] == '{' && trimmed[len(trimmed)-1] == '}'
}
