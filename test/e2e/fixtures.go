// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"time"
)

const (
	osvLodashQueryJSON = `{"vulns":[{"id":"GHSA-35jh-r3h4-6jhm","aliases":["CVE-2021-23337"],"summary":"Command Injection in lodash","database_specific":{"severity":"HIGH"}}]}`
	osvLog4jQueryJSON  = `{"vulns":[{"id":"GHSA-jfh8-c2jp-5v3q","aliases":["CVE-2021-44228"],"summary":"Log4Shell RCE","database_specific":{"severity":"CRITICAL"}}]}`

	ossIndexLodashReportJSON = `[{"coordinates":"pkg:npm/lodash@4.17.20","vulnerabilities":[{"id":"sonatype-2021-0001","title":"Command Injection","cvssScore":7.4,"cve":"CVE-2021-23337"}]}]`
	ossIndexLog4jReportJSON  = `[{"coordinates":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1","vulnerabilities":[{"id":"sonatype-2021-44228","title":"Log4Shell RCE","cvssScore":10.0,"cve":"CVE-2021-44228"}]}]`
)

// NewFixtureHandler returns an HTTP handler that serves recorded OSV and
// Sonatype OSS Index responses for deterministic end-to-end tests and demos.
func NewFixtureHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		body, _ := io.ReadAll(r.Body)

		switch r.URL.Path {
		case "/healthz", "/api/v3/version":
			_, _ = w.Write([]byte(`{"status":"ok","version":"3.0.0"}`))
		case "/v1/querybatch":
			_, _ = w.Write([]byte(`{"results":[]}`))
		case "/v1/query":
			switch {
			case bytes.Contains(body, []byte("log4j-core")):
				_, _ = w.Write([]byte(osvLog4jQueryJSON))
			case bytes.Contains(body, []byte("lodash@4.17.20")):
				_, _ = w.Write([]byte(osvLodashQueryJSON))
			default:
				_, _ = w.Write([]byte(`{"vulns":[]}`))
			}
		default:
			switch {
			case bytes.Contains(body, []byte("log4j-core")):
				_, _ = w.Write([]byte(ossIndexLog4jReportJSON))
			case bytes.Contains(body, []byte("lodash@4.17.20")):
				_, _ = w.Write([]byte(ossIndexLodashReportJSON))
			default:
				var req struct {
					Coordinates []string `json:"coordinates"`
				}
				_ = json.Unmarshal(body, &req)
				coord := "pkg:generic/unknown@0.0.0"
				if len(req.Coordinates) > 0 && req.Coordinates[0] != "" {
					coord = req.Coordinates[0]
				}
				_ = json.NewEncoder(w).Encode([]map[string]any{
					{"coordinates": coord, "vulnerabilities": []any{}},
				})
			}
		}
	})
}

// ServeFixtures runs NewFixtureHandler on addr until ctx is canceled.
func ServeFixtures(ctx context.Context, addr string) error {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           NewFixtureHandler(),
		ReadHeaderTimeout: 5 * time.Second,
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
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(shutCtx)
	}
}
