// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package e2e

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"time"
)

const (
	lodashPURL          = "pkg:npm/lodash@4.17.20"
	log4jPURL           = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
	vscodeExtensionPURL = "pkg:vscode-extension/CodeInKlingon/git-worktree-menu@1.0.9?repository_url=https://open-vsx.org"

	osvNoVulnsJSON = `{"vulns":[]}`

	readHeaderTimeout = 5 * time.Second
	shutdownTimeout   = 5 * time.Second
)

var (
	//go:embed testdata/osv_npm_lodash_4.17.20.json
	osvLodashJSON string

	//go:embed testdata/osv_maven_log4j_core_2.14.1.json
	osvLog4jJSON string

	//go:embed testdata/osv_vscode_git_worktree_menu_1.0.9.json
	osvVSCodeMalwareJSON string

	//go:embed testdata/ossindex_npm_lodash_4.17.20.json
	ossIndexLodashJSON string

	//go:embed testdata/ossindex_maven_log4j_core_2.14.1.json
	ossIndexLog4jJSON string
)

type osvPackageKey struct {
	Ecosystem string
	Name      string
	Version   string
}

var (
	osvQueryByPURL = map[string]string{
		lodashPURL: osvLodashJSON,
		log4jPURL:  osvLog4jJSON,
	}
	osvQueryByPackage = map[osvPackageKey]string{
		{
			Ecosystem: "VSCode:https://open-vsx.org",
			Name:      "CodeInKlingon.git-worktree-menu",
			Version:   "1.0.9",
		}: osvVSCodeMalwareJSON,
	}
	osvVulnByID              = indexOSVVulns(osvLodashJSON, osvLog4jJSON, osvVSCodeMalwareJSON)
	ossIndexComponentByCoord = map[string]string{
		lodashPURL: ossIndexLodashJSON,
		log4jPURL:  ossIndexLog4jJSON,
	}
)

func indexOSVVulns(queryBodies ...string) map[string]string {
	byID := make(map[string]string)
	for _, body := range queryBodies {
		var parsed struct {
			Vulns []json.RawMessage `json:"vulns"`
		}
		if err := json.Unmarshal([]byte(body), &parsed); err != nil {
			continue
		}
		for _, raw := range parsed.Vulns {
			var header struct {
				ID string `json:"id"`
			}
			if err := json.Unmarshal(raw, &header); err == nil && header.ID != "" {
				byID[header.ID] = string(raw)
			}
		}
	}
	return byID
}

// NewFixtureHandler returns an HTTP handler that serves recorded OSV and
// Sonatype OSS Index responses for deterministic end-to-end tests and demos.
// It serves the recorded fixtures in testdata/ and reports every other PURL as
// clean. A request to a route or method the adapters do not use gets 404 or
// 405, so an adapter that calls the wrong endpoint fails the test.
func NewFixtureHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, `{"status":"ok"}`)
	})
	mux.HandleFunc("GET /api/v3/version", func(w http.ResponseWriter, r *http.Request) {
		if !checkOSSIndexAuth(w, r) {
			return
		}
		writeJSON(w, `{"version":"3.0.0"}`)
	})
	mux.HandleFunc("POST /v1/querybatch", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, `{"results":[]}`)
	})
	mux.HandleFunc("POST /v1/query", serveOSVQuery)
	mux.HandleFunc("GET /v1/vulns/{id}", serveOSVVuln)
	mux.HandleFunc("POST /api/v3/component-report", serveOSSIndexComponentReport)
	return mux
}

func serveOSVQuery(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Version string `json:"version"`
		Package struct {
			PURL      string `json:"purl"`
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "fixture server: invalid OSV query JSON", http.StatusBadRequest)
		return
	}
	switch {
	case req.Package.PURL != "" && req.Package.Name == "" && req.Package.Ecosystem == "" && req.Version == "":
		if body, ok := osvQueryByPURL[req.Package.PURL]; ok {
			writeJSON(w, body)
			return
		}
	case req.Package.PURL == "" && req.Package.Ecosystem != "" && req.Package.Name != "" && req.Version != "":
		key := osvPackageKey{
			Ecosystem: req.Package.Ecosystem,
			Name:      req.Package.Name,
			Version:   req.Version,
		}
		if body, ok := osvQueryByPackage[key]; ok {
			writeJSON(w, body)
			return
		}
	default:
		http.Error(w, "fixture server: OSV query needs package.purl or package.ecosystem+name+version", http.StatusBadRequest)
		return
	}
	writeJSON(w, osvNoVulnsJSON)
}

func serveOSVVuln(w http.ResponseWriter, r *http.Request) {
	body, ok := osvVulnByID[r.PathValue("id")]
	if !ok {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, body)
}

func serveOSSIndexComponentReport(w http.ResponseWriter, r *http.Request) {
	if !checkOSSIndexAuth(w, r) {
		return
	}
	var req struct {
		Coordinates []string `json:"coordinates"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.Coordinates) == 0 {
		http.Error(w, "fixture server: component-report needs coordinates", http.StatusBadRequest)
		return
	}
	reports := make([]json.RawMessage, 0, len(req.Coordinates))
	for _, coordinate := range req.Coordinates {
		if body, ok := ossIndexComponentByCoord[coordinate]; ok {
			reports = append(reports, json.RawMessage(body))
			continue
		}
		empty, _ := json.Marshal(struct {
			Coordinates     string          `json:"coordinates"`
			Vulnerabilities json.RawMessage `json:"vulnerabilities"`
		}{
			Coordinates:     coordinate,
			Vulnerabilities: json.RawMessage(`[]`),
		})
		reports = append(reports, empty)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(reports)
}

func checkOSSIndexAuth(w http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get("Authorization") == "" {
		return true
	}
	user, pass, ok := r.BasicAuth()
	if !ok || user == "" || pass == "" {
		http.Error(w, "fixture server: invalid OSS Index Basic Auth", http.StatusUnauthorized)
		return false
	}
	return true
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
