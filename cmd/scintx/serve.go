// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/eclipse-scintx/scintx/adapter"
	"github.com/eclipse-scintx/scintx/adapter/ossindex"
	"github.com/eclipse-scintx/scintx/adapter/osv"
	"github.com/eclipse-scintx/scintx/api"
	"github.com/eclipse-scintx/scintx/internal/blob"
	"github.com/eclipse-scintx/scintx/internal/config"
	"github.com/eclipse-scintx/scintx/internal/gateway"
	"github.com/eclipse-scintx/scintx/internal/policy"
	"github.com/eclipse-scintx/scintx/internal/server"
)

// warnAboutRiskyDefaults logs a warning for each default or setting that is
// fine for a local demo but unsafe or incomplete in production.
func warnAboutRiskyDefaults(cfg *config.Config, orch *gateway.Orchestrator, adapters []adapter.ProviderAdapter) {
	if cfg.Auth.BearerToken == "" {
		slog.Warn("no bearer token is configured: anyone who can reach this address can create and read submissions; " +
			"set SCINTX_AUTH_BEARER_TOKEN or SCINTX_AUTH_BEARER_TOKEN_FILE")
	}
	if !orch.HasExecutor() {
		slog.Warn("no provider adapters are configured: every submission will end as \"failed\" " +
			"(fail closed), because nothing can scan the artifact")
	}
	warnAboutUploadLimit(cfg, adapters)
}

// activeBlobBudget is the most bytes the blob directory holds at once: one
// file per upload slot and one per worker. It saturates at math.MaxInt64,
// because both factors are operator settings with no upper bound.
func activeBlobBudget(g config.GatewaySettings) int64 {
	slots := int64(g.Workers)
	if slots > math.MaxInt64-server.MaxConcurrentUploads {
		return math.MaxInt64
	}
	slots += server.MaxConcurrentUploads
	if g.MaxContentBytes > math.MaxInt64/slots {
		return math.MaxInt64
	}
	return slots * g.MaxContentBytes
}

func warnAboutUploadLimit(cfg *config.Config, adapters []adapter.ProviderAdapter) {
	if cfg.Gateway.MaxContentBytes > api.DefaultMaxContentBytes {
		slog.Warn("maxContentBytes is above the 64 MiB default: ensure blob storage and any reverse proxy are sized for it",
			"maxContentBytes", cfg.Gateway.MaxContentBytes,
			"blobDir", cfg.Storage.BlobDir,
			"activeBlobBudgetBytes", activeBlobBudget(cfg.Gateway),
			"uploadReadTimeout", cfg.Gateway.UploadReadTimeout().String(),
		)
	}
	hasContentAdapter := false
	for _, prov := range adapters {
		if prov == nil {
			continue
		}
		desc := prov.Descriptor()
		if !slices.Contains(desc.SupportedInputs.Types, adapter.InputTypeContent) {
			continue
		}
		hasContentAdapter = true
		if desc.SupportedInputs.MaxContentBytes > 0 && desc.SupportedInputs.MaxContentBytes < cfg.Gateway.MaxContentBytes {
			slog.Warn("maxContentBytes exceeds provider adapter limit: uploads above the adapter limit will skip this provider",
				"provider", desc.Slug,
				"adapterMaxContentBytes", desc.SupportedInputs.MaxContentBytes,
				"gatewayMaxContentBytes", cfg.Gateway.MaxContentBytes,
			)
		}
	}
	if cfg.Gateway.MaxContentBytes != api.DefaultMaxContentBytes && len(adapters) > 0 && !hasContentAdapter {
		slog.Warn("maxContentBytes was customized, but no configured provider adapter supports content uploads: uploaded files will end as \"failed\" (fail closed)",
			"maxContentBytes", cfg.Gateway.MaxContentBytes,
		)
	}
}

func runServe() error {
	cfgPath := os.Getenv("SCINTX_CONFIG")
	if cfgPath == "" {
		if _, err := os.Stat("gateway.yaml"); err == nil {
			cfgPath = "gateway.yaml"
		}
	}

	cfg, err := config.Load(cfgPath)
	if err != nil {
		return fmt.Errorf("load configuration: %w", err)
	}
	cat, err := policy.LoadCatalog(cfg.Gateway.PoliciesDir, cfg.Gateway.DefaultPolicy)
	if err != nil {
		return fmt.Errorf("load policies: %w", err)
	}

	store, err := gateway.OpenStore(cfg.Storage.DSN)
	if err != nil {
		return fmt.Errorf("open storage: %w", err)
	}
	// This Close is for the early returns below (a bad blob directory, or a
	// listener that fails to start). On a normal shutdown srv.Shutdown has
	// already closed the store, and closing it a second time does nothing.
	// The process is exiting and nothing can act on a close error, so the
	// error is dropped on purpose.
	defer func() { _ = store.Close() }()

	// Open the blob directory now, before serving. A missing or read-only
	// volume then stops the gateway at startup with a clear message. Without
	// this check it would only show up as a failed upload much later.
	blobs, err := blob.OpenFileStore(cfg.Storage.BlobDir)
	if err != nil {
		return fmt.Errorf("open blob storage %q: %w", cfg.Storage.BlobDir, err)
	}

	osvCfg, err := osv.ConfigFromEnv()
	if err != nil {
		return fmt.Errorf("load OSV adapter configuration: %w", err)
	}
	adapters := []adapter.ProviderAdapter{osv.NewAdapter(osvCfg, nil)}
	// The Sonatype Guide OSS Index Compatibility API adapter (#95) is
	// registered only when its environment configures it.
	ossCfg, ok, err := ossindex.ConfigFromEnv()
	if err != nil {
		return fmt.Errorf("load OSS Index adapter configuration: %w", err)
	}
	if ok {
		adapters = append(adapters, ossindex.NewAdapter(ossCfg, nil))
	}
	orch := gateway.NewOrchestratorWithAdapters(cfg, store, blobs, cat, adapters...)
	srv := server.New(cfg, store, orch)
	logStartup(cfg, cfgPath, cat, adapters)
	warnAboutRiskyDefaults(cfg, orch, adapters)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		if serveErr := srv.Start(); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
		close(errCh)
	}()

	select {
	case serveErr := <-errCh:
		return serveErr
	case <-ctx.Done():
		slog.Info("shutting down Eclipse SCINTX gateway", "instanceId", cfg.Gateway.InstanceID)
		shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(shutCtx)
	}
}

// logStartup reports what this process is, the configuration it resolved,
// and each provider adapter it will call. It runs before the listener opens,
// so a failure to bind still leaves a record of what was about to start.
// Secrets stay out of these lines: the bearer token is only "bearer" or
// "disabled", and the database location comes from gateway.DescribeStorage.
func logStartup(cfg *config.Config, cfgPath string, cat *policy.Catalog, adapters []adapter.ProviderAdapter) {
	slog.Info("starting Eclipse SCINTX gateway",
		"version", cfg.Gateway.Version,
		"instanceId", cfg.Gateway.InstanceID,
		"go", runtime.Version(),
	)
	slog.Info("configuration", configLogAttrs(cfg, cfgPath)...)
	for _, pol := range cat.List() {
		slog.Info("loaded policy",
			"policy", pol.ID,
			"version", pol.Version,
			"default", pol.ID == cat.DefaultID(),
			"evaluationDeadline", pol.EvaluationDeadline,
		)
	}
	for _, prov := range adapters {
		if prov == nil {
			continue
		}
		slog.Info("using provider adapter", providerLogAttrs(prov.Descriptor())...)
	}
	warnAboutMissingProviders(cat, adapters)
}

// warnAboutMissingProviders names each provider that a policy requests but this
// gateway does not have. Reports under that policy never get complete evidence.
func warnAboutMissingProviders(cat *policy.Catalog, adapters []adapter.ProviderAdapter) {
	registered := make(map[string]bool, len(adapters))
	for _, prov := range adapters {
		if prov != nil {
			registered[prov.Descriptor().Slug] = true
		}
	}
	for _, pol := range cat.List() {
		for _, slug := range pol.Providers.Requested {
			if !registered[slug] {
				slog.Warn("policy requests a provider that is not configured: its evidence will be partial at best",
					"policy", pol.ID, "provider", slug)
			}
		}
	}
}

func configLogAttrs(cfg *config.Config, cfgPath string) []any {
	source := "defaults"
	if cfgPath != "" {
		source = cfgPath
	}
	authMode := "disabled"
	if cfg.Auth.BearerToken != "" {
		authMode = "bearer"
	}
	driver, database := gateway.DescribeStorage(cfg.Storage.DSN)
	attrs := []any{
		"config", source,
		// The revision is a short hash of the resolved configuration.
		// Logging it lets an operator see at a glance whether two
		// instances run the same configuration.
		"revision", cfg.Revision,
		"listenAddr", cfg.Gateway.ListenAddr,
		"workers", cfg.Gateway.Workers,
		"maxContentBytes", cfg.Gateway.MaxContentBytes,
		"uploadReadTimeout", cfg.Gateway.UploadReadTimeout().String(),
		"storage", driver,
	}
	if database != "" {
		attrs = append(attrs, "database", database)
	}
	return append(attrs,
		"blobDir", cfg.Storage.BlobDir,
		"policiesDir", cfg.Gateway.PoliciesDir,
		"defaultPolicy", cfg.Gateway.DefaultPolicy,
		"auth", authMode,
	)
}

func providerLogAttrs(desc adapter.AdapterDescriptor) []any {
	attrs := []any{
		"provider", desc.Slug,
		"version", desc.AdapterVersion,
		"inputs", joinInputTypes(desc.SupportedInputs.Types),
	}
	if len(desc.SupportedInputs.Ecosystems) > 0 {
		attrs = append(attrs, "ecosystems", joinEcosystems(desc.SupportedInputs.Ecosystems))
	}
	if desc.SupportedInputs.MaxContentBytes > 0 {
		attrs = append(attrs, "maxContentBytes", desc.SupportedInputs.MaxContentBytes)
	}
	if caps := formatCapabilities(desc.Capabilities); caps != "" {
		attrs = append(attrs, "capabilities", caps)
	}
	return attrs
}

func joinInputTypes(types []adapter.ArtifactInputType) string {
	names := make([]string, len(types))
	for i, typ := range types {
		names[i] = string(typ)
	}
	return strings.Join(names, ",")
}

func joinEcosystems(ecosystems []adapter.Ecosystem) string {
	names := make([]string, len(ecosystems))
	for i, eco := range ecosystems {
		names[i] = string(eco)
	}
	return strings.Join(names, ",")
}

// formatCapabilities lists capabilities in sorted order. Map iteration order
// is random, and this line is compared across restarts.
func formatCapabilities(caps map[adapter.Capability]adapter.CapabilityDescriptor) string {
	if len(caps) == 0 {
		return ""
	}
	names := make([]adapter.Capability, 0, len(caps))
	for name := range caps {
		names = append(names, name)
	}
	slices.Sort(names)
	parts := make([]string, 0, len(names))
	for _, name := range names {
		checks := make([]string, len(caps[name].Checks))
		for i, check := range caps[name].Checks {
			checks[i] = string(check)
		}
		if len(checks) == 0 {
			parts = append(parts, string(name))
			continue
		}
		parts = append(parts, string(name)+":"+strings.Join(checks, "+"))
	}
	return strings.Join(parts, ",")
}
