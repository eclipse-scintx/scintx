// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package e2e

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"time"
)

const (
	lodashPURL = "pkg:npm/lodash@4.17.20"
	log4jPURL  = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"

	osvNoVulnsJSON = `{"vulns":[]}`

	readHeaderTimeout = 5 * time.Second
	shutdownTimeout   = 5 * time.Second
)

// The canned responses are hand-written and carry only the fields the
// adapters read. They are not captures of real provider responses.
var (
	osvQueryJSON = map[string]string{
		lodashPURL: `{"vulns":[{"id":"GHSA-35jh-r3h4-6jhm","aliases":["CVE-2021-23337"],"summary":"Command Injection in lodash","database_specific":{"severity":"HIGH"}}]}`,
		log4jPURL:  `{"vulns":[{"id":"GHSA-jfh8-c2jp-5v3q","aliases":["CVE-2021-44228"],"summary":"Log4Shell RCE","database_specific":{"severity":"CRITICAL"}}]}`,
	}
	ossIndexVulnerabilitiesJSON = map[string]string{
		lodashPURL: `[{"id":"sonatype-2021-0001","title":"Command Injection","cvssScore":7.4,"cve":"CVE-2021-23337"}]`,
		log4jPURL:  `[{"id":"sonatype-2021-44228","title":"Log4Shell RCE","cvssScore":10.0,"cve":"CVE-2021-44228"}]`,
	}
)

// NewFixtureHandler returns an HTTP handler that serves canned OSV and
// Sonatype OSS Index responses for deterministic end-to-end tests and demos.
// It knows the two vulnerable PURLs above and reports every other PURL as
// clean. A request to a route or method the adapters do not use gets 404, so
// an adapter that calls the wrong endpoint fails the test.
func NewFixtureHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, `{"status":"ok"}`)
	})
	mux.HandleFunc("GET /api/v3/version", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, `{"version":"3.0.0"}`)
	})
	mux.HandleFunc("POST /v1/querybatch", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, `{"results":[]}`)
	})
	mux.HandleFunc("POST /v1/query", serveOSVQuery)
	mux.HandleFunc("POST /api/v3/component-report", serveOSSIndexComponentReport)
	return mux
}

func serveOSVQuery(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Package struct {
			PURL string `json:"purl"`
		} `json:"package"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Package.PURL == "" {
		http.Error(w, "fixture server: OSV query needs package.purl", http.StatusBadRequest)
		return
	}
	if body, ok := osvQueryJSON[req.Package.PURL]; ok {
		writeJSON(w, body)
		return
	}
	writeJSON(w, osvNoVulnsJSON)
}

func serveOSSIndexComponentReport(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Coordinates []string `json:"coordinates"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.Coordinates) == 0 {
		http.Error(w, "fixture server: component-report needs coordinates", http.StatusBadRequest)
		return
	}
	type componentReport struct {
		Coordinates     string          `json:"coordinates"`
		Vulnerabilities json.RawMessage `json:"vulnerabilities"`
	}
	reports := make([]componentReport, 0, len(req.Coordinates))
	for _, coordinate := range req.Coordinates {
		vulnerabilities, ok := ossIndexVulnerabilitiesJSON[coordinate]
		if !ok {
			vulnerabilities = `[]`
		}
		reports = append(reports, componentReport{coordinate, json.RawMessage(vulnerabilities)})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(reports)
}

func writeJSON(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(body))
}

// ServeFixtures serves NewFixtureHandler on ln until ctx is canceled.
func ServeFixtures(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler:           NewFixtureHandler(),
		ReadHeaderTimeout: readHeaderTimeout,
	}
	errCh := make(chan error, 1)
	go func() {
		if serveErr := srv.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
		close(errCh)
	}()
	select {
	case serveErr := <-errCh:
		return serveErr
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		return srv.Shutdown(shutCtx)
	}
}
