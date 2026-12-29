// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

// Package server implements the Eclipse SCINTX HTTP gateway endpoints.
package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/eclipse-scintx/scintx/api"
	"github.com/eclipse-scintx/scintx/internal/auth"
	"github.com/eclipse-scintx/scintx/internal/config"
	"github.com/eclipse-scintx/scintx/internal/gateway"
)

// LifecycleState represents the explicit state machine of the HTTP gateway server:
//
//	StateReady -> StateDraining -> StateStopped
type LifecycleState int32

const (
	StateReady    LifecycleState = 1
	StateDraining LifecycleState = 2
	StateStopped  LifecycleState = 3
)

// MaxConcurrentUploads caps how many multipart requests may run at the same
// time, so a burst of uploads cannot fill the blob directory with staging
// files.
const MaxConcurrentUploads = 16

// The timeouts below, together with GatewaySettings.UploadReadTimeout, stop
// a slow client from holding a connection open forever.
const (
	// readHeaderTimeout bounds how long the request headers may take.
	// Headers are small, so a slow sender here is stalling.
	readHeaderTimeout = 10 * time.Second
	// writeTimeoutMargin is the time left to write the response after an
	// upload that used the whole UploadReadTimeout.
	writeTimeoutMargin = 30 * time.Second
	// idleTimeout closes a keep-alive connection that sends no new request.
	idleTimeout = 2 * time.Minute
)

// Server wraps the HTTP mux, configuration, store, orchestrator, and server
// lifecycle state machine.
type Server struct {
	cfg          *config.Config
	store        gateway.Store
	orchestrator *gateway.Orchestrator
	httpServer   *http.Server
	state        atomic.Int32
	uploadSlots  chan struct{}
}

// New creates a configured HTTP gateway Server in StateReady.
func New(cfg *config.Config, store gateway.Store, orch *gateway.Orchestrator) *Server {
	s := &Server{
		cfg:          cfg,
		store:        store,
		orchestrator: orch,
		uploadSlots:  make(chan struct{}, MaxConcurrentUploads),
	}
	s.state.Store(int32(StateReady))
	readTimeout := cfg.Gateway.UploadReadTimeout()
	s.httpServer = &http.Server{
		Addr:              cfg.Gateway.ListenAddr,
		Handler:           s.Routes(),
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      readTimeout + writeTimeoutMargin,
		IdleTimeout:       idleTimeout,
	}
	return s
}

// State returns the current server lifecycle state.
func (s *Server) State() LifecycleState {
	return LifecycleState(s.state.Load())
}

func (s *Server) acquireUploadSlot() (func(), bool) {
	select {
	case s.uploadSlots <- struct{}{}:
		return func() { <-s.uploadSlots }, true
	default:
		return nil, false
	}
}

// Routes returns the HTTP handler with all gateway endpoints wired.
func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()

	// Unauthenticated liveness and readiness probes.
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("GET /readyz", s.handleReadyz)

	// Submission creation, validation, status retrieval, and report retrieval.
	mux.HandleFunc("POST /v1/submissions", s.handleCreateSubmission)
	mux.HandleFunc("GET /v1/submissions/{id}", s.handleGetSubmission)
	mux.HandleFunc("GET /v1/submissions/{id}/aggregate-report", s.handleGetAggregateReport)
	mux.HandleFunc("GET /v1/submissions/{id}/policy-report", s.handleGetPolicyReport)

	return auth.Middleware(s.cfg.Auth.BearerToken, mux)
}

// Start begins listening and serving HTTP, or HTTPS when TLS is configured.
// The key pair loads before the listener opens, so a bad certificate stops
// startup without a "listening" line. The listening log uses the bound
// address, so a port of 0 shows the port the kernel chose.
func (s *Server) Start() error {
	g := s.cfg.Gateway
	if g.TLSEnabled() {
		cert, err := tls.LoadX509KeyPair(g.TLSCertFile, g.TLSKeyFile)
		if err != nil {
			return fmt.Errorf("load TLS key pair: %w", err)
		}
		s.httpServer.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	}
	ln, err := net.Listen("tcp", s.httpServer.Addr)
	if err != nil {
		return err
	}
	if g.TLSEnabled() {
		slog.Info("listening", "address", ln.Addr().String(), "scheme", "https")
		return s.httpServer.ServeTLS(ln, "", "")
	}
	slog.Info("listening", "address", ln.Addr().String(), "scheme", "http")
	return s.httpServer.Serve(ln)
}

// Shutdown transitions the server from StateReady to StateDraining, drains
// HTTP connections, waits for any in-flight submission up to ctx deadline,
// closes the persistent store, and transitions to StateStopped.
func (s *Server) Shutdown(ctx context.Context) error {
	s.state.Store(int32(StateDraining))
	err := s.httpServer.Shutdown(ctx)
	s.orchestrator.ShutdownWithContext(ctx)
	_ = s.store.Close()
	s.state.Store(int32(StateStopped))
	return err
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// maxProblemDetailBytes caps the "detail" text of a problem response.
const maxProblemDetailBytes = 512

func writeProblem(w http.ResponseWriter, status int, title, detail string) {
	// The detail may quote client input. Do not send a huge value back.
	if len(detail) > maxProblemDetailBytes {
		detail = strings.ToValidUTF8(detail[:maxProblemDetailBytes], "") + "..."
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(api.ProblemDetails{
		Type:   "https://scintx.example/problems/" + title,
		Title:  title,
		Status: status,
		Detail: detail,
	})
}

// problem is a problem response with a fixed, public detail text.
type problem struct {
	status int
	title  string
	detail string
}

// storageError is the 500 problem for a failed read or write of our own
// storage.
func storageError(detail string) problem {
	return problem{http.StatusInternalServerError, "storage_error", detail}
}

// writeHiddenError logs the real error and sends the caller the fixed
// problem p. A storage error can name hosts, users, databases, and file
// paths, and one endpoint that reports them (/readyz) needs no login. So
// the real error goes to the log only.
//
// logAttrs are extra key-value pairs for the log line.
func writeHiddenError(w http.ResponseWriter, level slog.Level, logMsg string, err error, p problem, logAttrs ...any) {
	slog.Log(context.Background(), level, logMsg, append(logAttrs, "error", err)...)
	writeProblem(w, p.status, p.title, p.detail)
}
