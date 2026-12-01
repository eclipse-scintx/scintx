// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package osv

import (
	"context"
	"encoding/json"
)

// queryPlanAnswer is what OSV returned for one osvQueryPlan.
type queryPlanAnswer struct {
	// vulns are the records of the PURL query. When that query found
	// nothing, they are the records of the fallback queries.
	vulns []Vulnerability
	// rawPages are the raw response pages of every query that was sent.
	rawPages []json.RawMessage
	// fallbackTried lists the fallback queries that were sent, each as
	// "<ecosystem>/<name>".
	fallbackTried []string
	// fallbackEcosystem and fallbackPackage name the first fallback query
	// that returned a record. They are empty when no fallback query did.
	fallbackEcosystem, fallbackPackage string
}

// runQueryPlan sends the queries of plan to OSV. The PURL query goes first,
// when OSV supports it for this PURL type. The fallback queries are sent only
// when the PURL query found nothing (#96).
func (a *Adapter) runQueryPlan(ctx context.Context, plan osvQueryPlan) (queryPlanAnswer, error) {
	var answer queryPlanAnswer
	if plan.SendPURLQuery {
		vulns, pages, err := a.queryAllPages(ctx, QueryRequest{
			Package: &PackageQuery{PURL: plan.QueryPURL},
		})
		if err != nil {
			return queryPlanAnswer{}, err
		}
		answer.vulns, answer.rawPages = vulns, pages
	}
	if len(answer.vulns) > 0 {
		return answer, nil
	}
	if err := a.runFallbackQueries(ctx, plan.FallbackQueries, &answer); err != nil {
		return queryPlanAnswer{}, err
	}
	return answer, nil
}

// runFallbackQueries sends every fallback query and adds the results to
// answer. Two spellings of one package can return the same advisory, so a
// record whose ID was already seen is dropped.
func (a *Adapter) runFallbackQueries(ctx context.Context, queries []QueryRequest, answer *queryPlanAnswer) error {
	seenIDs := make(map[string]struct{})
	for _, query := range queries {
		vulns, pages, err := a.queryAllPages(ctx, query)
		if err != nil {
			return err
		}
		answer.rawPages = append(answer.rawPages, pages...)
		if query.Package != nil {
			answer.fallbackTried = append(answer.fallbackTried, query.Package.Ecosystem+"/"+query.Package.Name)
			if len(vulns) > 0 && answer.fallbackEcosystem == "" {
				answer.fallbackEcosystem = query.Package.Ecosystem
				answer.fallbackPackage = query.Package.Name
			}
		}
		for _, v := range vulns {
			if v.ID != "" {
				if _, seen := seenIDs[v.ID]; seen {
					continue
				}
				seenIDs[v.ID] = struct{}{}
			}
			answer.vulns = append(answer.vulns, v)
		}
	}
	return nil
}
