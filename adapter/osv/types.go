// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package osv

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/eclipse-scintx/scintx/adapter"
)

// This file defines the wire structures used by the OSV.dev HTTP v1 API
// (POST /v1/query and GET /v1/vulns/{id}) so the adapter can query package
// advisories and retrieve full records for normalization (#94).

// QueryRequest is the JSON request body sent to POST /v1/query.
type QueryRequest struct {
	Package   *PackageQuery `json:"package,omitempty"`
	Version   string        `json:"version,omitempty"`
	PageToken string        `json:"page_token,omitempty"`
}

// PackageQuery identifies a package in an OSV query by PURL or by ecosystem and name.
type PackageQuery struct {
	PURL      string `json:"purl,omitempty"`
	Ecosystem string `json:"ecosystem,omitempty"`
	Name      string `json:"name,omitempty"`
}

// QueryResponse is the JSON payload returned by POST /v1/query.
type QueryResponse struct {
	Vulns         []Vulnerability `json:"vulns"`
	NextPageToken string          `json:"next_page_token,omitempty"`
}

// Vulnerability represents an OSV schema record returned by POST /v1/query
// or GET /v1/vulns/{id}. It preserves identifiers, relationships, severity,
// affected package ranges, references, and database-specific metadata needed
// for SCINTX normalization (#94, #98).
type Vulnerability struct {
	SchemaVersion    string           `json:"schema_version,omitempty"`
	ID               string           `json:"id"`
	Summary          string           `json:"summary,omitempty"`
	Details          string           `json:"details,omitempty"`
	Aliases          []string         `json:"aliases,omitempty"`
	Related          []string         `json:"related,omitempty"`
	Upstream         []string         `json:"upstream,omitempty"`
	Published        string           `json:"published,omitempty"`
	Modified         string           `json:"modified,omitempty"`
	Withdrawn        string           `json:"withdrawn,omitempty"`
	Severity         []SeverityEntry  `json:"severity,omitempty"`
	Affected         []AffectedEntry  `json:"affected,omitempty"`
	References       []ReferenceEntry `json:"references,omitempty"`
	DatabaseSpecific map[string]any   `json:"database_specific,omitempty"`
}

// SeverityEntry represents an entry in an OSV record's top-level or package-level
// severity array (for example, CVSS_V3 or CVSS_V4 score strings).
type SeverityEntry struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

// AffectedEntry describes one package and version range affected by an OSV advisory.
type AffectedEntry struct {
	Package           *PackageQuery   `json:"package,omitempty"`
	Severity          []SeverityEntry `json:"severity,omitempty"`
	Ranges            []RangeEntry    `json:"ranges,omitempty"`
	Versions          []string        `json:"versions,omitempty"`
	EcosystemSpecific map[string]any  `json:"ecosystem_specific,omitempty"`
	DatabaseSpecific  map[string]any  `json:"database_specific,omitempty"`
}

// RangeEntry describes a version range (SEMVER, ECOSYSTEM, or GIT) in an OSV record.
type RangeEntry struct {
	Type   string       `json:"type"`
	Repo   string       `json:"repo,omitempty"`
	Events []EventEntry `json:"events,omitempty"`
}

// EventEntry marks a version boundary (introduced, fixed, last_affected, limit).
type EventEntry struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
	Limit        string `json:"limit,omitempty"`
}

// ReferenceEntry holds an external URL (ADVISORY, WEB, FIX, REPORT, PACKAGE) on an OSV record.
type ReferenceEntry struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

// isStubRecord reports whether a Vulnerability entry returned by a query only
// contains minimal index fields (such as id and modified) and therefore needs
// a follow-up GET /v1/vulns/{id} call to retrieve the full record before
// normalization (#94).
func isStubRecord(v Vulnerability) bool {
	return v.Summary == "" &&
		v.Details == "" &&
		len(v.Aliases) == 0 &&
		len(v.Severity) == 0 &&
		len(v.Affected) == 0 &&
		len(v.References) == 0 &&
		len(v.DatabaseSpecific) == 0
}

// hydrateRecords ensures every Vulnerability returned by a query contains the
// full fields needed for normalization. When a query entry is a stub (only id
// and modified), hydrateRecords fetches the full record via GET /v1/vulns/{id}.
func (a *Adapter) hydrateRecords(ctx context.Context, vulns []Vulnerability) ([]Vulnerability, []json.RawMessage, error) {
	hydrated := make([]Vulnerability, 0, len(vulns))
	var fetchedRaw []json.RawMessage
	for _, v := range vulns {
		if strings.TrimSpace(v.ID) == "" {
			return nil, nil, &adapter.AdapterError{Code: adapter.ErrMalformedResponse, Message: "OSV advisory record is missing required id field"}
		}
		if !isStubRecord(v) {
			hydrated = append(hydrated, v)
			continue
		}
		full, raw, err := a.GetVulnerability(ctx, v.ID)
		if err != nil {
			return nil, nil, err
		}
		hydrated = append(hydrated, full)
		if raw != nil {
			fetchedRaw = append(fetchedRaw, raw)
		}
	}
	return hydrated, fetchedRaw, nil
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
