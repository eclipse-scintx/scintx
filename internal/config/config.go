// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

// Package config loads and validates Eclipse SCINTX gateway configuration and
// credential overrides.
package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/eclipse-scintx/scintx/api"
	"gopkg.in/yaml.v3"
)

// Config holds the complete gateway configuration.
type Config struct {
	Gateway GatewaySettings `yaml:"gateway" json:"gateway"`
	Storage StorageSettings `yaml:"storage" json:"storage"`
	Auth    AuthSettings    `yaml:"auth" json:"auth"`

	// Revision is a short SHA-256 fingerprint of the resolved configuration.
	Revision string `yaml:"-" json:"-"`
}

// GatewaySettings configures HTTP server, worker concurrency, and submission limits.
type GatewaySettings struct {
	InstanceID      string `yaml:"instanceId" json:"instanceId"`
	Version         string `yaml:"version" json:"version"`
	ListenAddr      string `yaml:"listenAddr" json:"listenAddr"`
	MaxContentBytes int64  `yaml:"maxContentBytes" json:"maxContentBytes"`
	// Workers sets the number of concurrent background worker goroutines that
	// claim and execute submissions in parallel. This allows fast HTTP tasks to
	// proceed alongside multi-minute local binary analyses without head-of-line blocking.
	Workers int `yaml:"workers" json:"workers"`
	// TLSCertFile and TLSKeyFile are PEM files. With both set the gateway
	// serves HTTPS. With both empty it serves plain HTTP, for a loopback
	// address or a reverse proxy that ends TLS.
	TLSCertFile string `yaml:"tlsCertFile" json:"tlsCertFile"`
	TLSKeyFile  string `yaml:"tlsKeyFile" json:"tlsKeyFile"`
	// PolicyFile is an optional path to a YAML policy definition (#118).
	// PoliciesDir is an optional directory of YAML policy files (#68, #73).
	// DefaultPolicy names the default policy ID when a submission omits policy.
	PolicyFile    string `yaml:"policyFile,omitempty" json:"policyFile,omitempty"`
	PoliciesDir   string `yaml:"policiesDir,omitempty" json:"policiesDir,omitempty"`
	DefaultPolicy string `yaml:"defaultPolicy,omitempty" json:"defaultPolicy,omitempty"`
}

// TLSEnabled reports whether the gateway serves HTTPS.
func (g GatewaySettings) TLSEnabled() bool {
	return g.TLSCertFile != ""
}

const (
	// minUploadReadTimeout is the shortest request read timeout.
	minUploadReadTimeout = 5 * time.Minute
	// uploadTimeoutPerChunk is the time budget per DefaultMaxContentBytes
	// (64 MiB/min, about 8.5 Mbit/s) once an upload exceeds the 5-minute floor.
	uploadTimeoutPerChunk = time.Minute
	// maxUploadReadTimeout caps the derived read timeout so a very large
	// MaxContentBytes cannot overflow time.Duration.
	maxUploadReadTimeout = 24 * time.Hour
)

// UploadReadTimeout returns how long one request, body included, may take
// to arrive. It is at least minUploadReadTimeout and grows at 1 minute per
// 64 MiB (DefaultMaxContentBytes) above that floor.
func (g GatewaySettings) UploadReadTimeout() time.Duration {
	if g.MaxContentBytes <= api.DefaultMaxContentBytes {
		return minUploadReadTimeout
	}
	maxChunks := int64(maxUploadReadTimeout / uploadTimeoutPerChunk)
	chunks := (g.MaxContentBytes-1)/api.DefaultMaxContentBytes + 1
	if chunks > maxChunks {
		return maxUploadReadTimeout
	}
	return max(minUploadReadTimeout, time.Duration(chunks)*uploadTimeoutPerChunk)
}

// StorageSettings configures persistent submission storage (SQLite or PostgreSQL).
type StorageSettings struct {
	// DSN is a SQLite path/URI (e.g. "file:data/scintx.db") or a PostgreSQL
	// connection URI ("postgres://..."). Use "memory" for in-memory storage.
	DSN string `yaml:"dsn" json:"dsn"`
	// BlobDir is the directory that holds uploaded content until its
	// submission is finished. Instances that share one database must share it.
	// An empty value is refused at startup by blob.OpenFileStore.
	BlobDir string `yaml:"blobDir" json:"blobDir"`
}

// AuthSettings configures optional inbound authentication for /v1/* endpoints.
type AuthSettings struct {
	BearerToken string `yaml:"-" json:"-"`
}

// DefaultWorkers returns a sensible default worker pool size based on CPU count.
func DefaultWorkers() int {
	n := runtime.NumCPU()
	if n < 4 {
		return 4
	}
	if n > 16 {
		return 16
	}
	return n
}

// Default returns the built-in default gateway configuration.
func Default() *Config {
	return &Config{
		Gateway: GatewaySettings{
			InstanceID:      "gateway-001",
			Version:         "0.1.0",
			ListenAddr:      "127.0.0.1:8080",
			MaxContentBytes: api.DefaultMaxContentBytes,
			Workers:         DefaultWorkers(),
		},
		Storage: StorageSettings{
			DSN:     "file:data/scintx.db",
			BlobDir: "data/blobs",
		},
	}
}

// Load reads configuration from an optional YAML file and applies environment
// variable and secret file overrides in precedence order:
//  1. Environment variables / *_FILE secret files (highest precedence)
//  2. Gateway configuration file (gateway.yaml)
//  3. Built-in defaults (lowest precedence)
func Load(path string) (*Config, error) {
	cfg := Default()

	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read config file %q: %w", path, err)
		}
		if len(bytes.TrimSpace(data)) > 0 {
			dec := yaml.NewDecoder(bytes.NewReader(data))
			dec.KnownFields(true)
			if err := dec.Decode(cfg); err != nil {
				return nil, fmt.Errorf("parse config file %q: %w", path, err)
			}
		}
	}

	if err := applyEnvOverrides(cfg); err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	// The revision ends up in the startup log, so it must not be a hash of
	// anything secret. The DSN can hold a database password, and a short hash
	// of it could help someone guess that password offline. So hash a copy
	// with the DSN blanked out. (The bearer token has `yaml:"-"` and is never
	// part of the hash.) The cost: two instances that differ ONLY in their
	// DSN show the same revision.
	forHash := *cfg
	forHash.Storage.DSN = ""
	raw, _ := yaml.Marshal(&forHash)
	sum := sha256.Sum256(raw)
	cfg.Revision = hex.EncodeToString(sum[:6])
	return cfg, nil
}

func applyEnvOverrides(cfg *Config) error {
	if v := strings.TrimSpace(os.Getenv("SCINTX_ADDR")); v != "" {
		cfg.Gateway.ListenAddr = v
	}
	if v := strings.TrimSpace(os.Getenv("SCINTX_INSTANCE_ID")); v != "" {
		cfg.Gateway.InstanceID = v
	}
	if v := strings.TrimSpace(os.Getenv("SCINTX_WORKERS")); v != "" {
		workers, err := strconv.Atoi(v)
		if err != nil || workers <= 0 {
			return fmt.Errorf("invalid SCINTX_WORKERS %q: must be a positive integer", v)
		}
		cfg.Gateway.Workers = workers
	}
	if v := strings.TrimSpace(os.Getenv("SCINTX_MAX_CONTENT_BYTES")); v != "" {
		maxBytes, err := strconv.ParseInt(v, 10, 64)
		if err != nil || maxBytes <= 0 {
			return fmt.Errorf("invalid SCINTX_MAX_CONTENT_BYTES %q: must be a positive integer", v)
		}
		cfg.Gateway.MaxContentBytes = maxBytes
	}
	if v := strings.TrimSpace(os.Getenv("SCINTX_BLOB_DIR")); v != "" {
		cfg.Storage.BlobDir = v
	}
	if v := strings.TrimSpace(os.Getenv("SCINTX_TLS_CERT_FILE")); v != "" {
		cfg.Gateway.TLSCertFile = v
	}
	if v := strings.TrimSpace(os.Getenv("SCINTX_TLS_KEY_FILE")); v != "" {
		cfg.Gateway.TLSKeyFile = v
	}
	if v := strings.TrimSpace(os.Getenv("SCINTX_POLICY_FILE")); v != "" {
		cfg.Gateway.PolicyFile = v
	}
	if v := strings.TrimSpace(os.Getenv("SCINTX_POLICIES_DIR")); v != "" {
		cfg.Gateway.PoliciesDir = v
	}
	if v := strings.TrimSpace(os.Getenv("SCINTX_DEFAULT_POLICY")); v != "" {
		cfg.Gateway.DefaultPolicy = v
	}

	dbDSN, err := resolveSecret("SCINTX_DATABASE_URL")
	if err != nil {
		return err
	}
	if dbDSN != "" {
		cfg.Storage.DSN = dbDSN
	}

	bearer, err := resolveSecret("SCINTX_AUTH_BEARER_TOKEN")
	if err != nil {
		return err
	}
	if bearer != "" {
		cfg.Auth.BearerToken = bearer
	}
	return nil
}

func resolveSecret(envName string) (string, error) {
	fileEnv := envName + "_FILE"
	if filePath := strings.TrimSpace(os.Getenv(fileEnv)); filePath != "" {
		// The operator sets this path in a *_FILE variable. No request can.
		data, err := os.ReadFile(filePath) //nolint:gosec // G703: trusted path, see above.
		if err != nil {
			return "", fmt.Errorf("read secret file %s=%q: %w", fileEnv, filePath, err)
		}
		secret := strings.TrimSpace(string(data))
		if secret == "" {
			return "", fmt.Errorf("secret file %s=%q is empty", fileEnv, filePath)
		}
		return secret, nil
	}
	return strings.TrimSpace(os.Getenv(envName)), nil
}

// Validate checks structural configuration rules at startup.
func (c *Config) Validate() error {
	if strings.TrimSpace(c.Gateway.InstanceID) == "" {
		return fmt.Errorf("gateway.instanceId is required")
	}
	if strings.TrimSpace(c.Gateway.Version) == "" {
		return fmt.Errorf("gateway.version is required")
	}
	if strings.TrimSpace(c.Gateway.ListenAddr) == "" {
		return fmt.Errorf("gateway.listenAddr is required")
	}
	if c.Gateway.MaxContentBytes <= 0 {
		return fmt.Errorf("gateway.maxContentBytes must be positive")
	}
	if c.Gateway.Workers <= 0 {
		return fmt.Errorf("gateway.workers must be positive")
	}
	if (c.Gateway.TLSCertFile == "") != (c.Gateway.TLSKeyFile == "") {
		return fmt.Errorf("gateway.tlsCertFile and gateway.tlsKeyFile must be set together")
	}
	if strings.TrimSpace(c.Storage.DSN) == "" {
		return fmt.Errorf("storage.dsn is required")
	}
	return nil
}
