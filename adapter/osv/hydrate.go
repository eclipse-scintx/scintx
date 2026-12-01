// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package osv

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/eclipse-scintx/scintx/adapter"
)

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
