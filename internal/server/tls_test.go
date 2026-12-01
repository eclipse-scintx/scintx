// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/eclipse-scintx/scintx/internal/config"
	"github.com/eclipse-scintx/scintx/internal/gateway"
)

// writeSelfSignedCert writes a PEM certificate for 127.0.0.1 and its key
// into dir, and returns their paths and a pool that trusts the certificate.
func writeSelfSignedCert(t *testing.T, dir string) (certFile, keyFile string, pool *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certFile = filepath.Join(dir, "cert.pem")
	keyFile = filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool = x509.NewCertPool()
	pool.AddCert(cert)
	return certFile, keyFile, pool
}

// freeLoopbackAddr returns a 127.0.0.1 address with a port that was free a
// moment ago. Start opens its own listener, so the test cannot pass one in.
func freeLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func startGateway(t *testing.T, cfg *config.Config) <-chan error {
	t.Helper()
	store := gateway.NewMemoryStore()
	orch := gateway.NewOrchestratorWithExecutor(cfg, store, newTestBlobs(t), succeedingHook)
	srv := New(cfg, store, orch)
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Start() }()
	t.Cleanup(func() {
		_ = srv.httpServer.Close()
		orch.Shutdown()
	})
	return errCh
}

func TestStartServesHTTPSWithConfiguredKeyPair(t *testing.T) {
	certFile, keyFile, pool := writeSelfSignedCert(t, t.TempDir())
	cfg := config.Default()
	cfg.Gateway.ListenAddr = freeLoopbackAddr(t)
	cfg.Gateway.TLSCertFile = certFile
	cfg.Gateway.TLSKeyFile = keyFile
	errCh := startGateway(t, cfg)

	client := &http.Client{
		Timeout:   2 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}},
	}
	url := "https://" + cfg.Gateway.ListenAddr + "/healthz"
	var resp *http.Response
	var err error
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		select {
		case startErr := <-errCh:
			t.Fatalf("Start returned early: %v", startErr)
		default:
		}
		if resp, err = client.Get(url); err == nil {
			break
		}
	}
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s = %d, want 200", url, resp.StatusCode)
	}

	plain, err := http.Get("http://" + cfg.Gateway.ListenAddr + "/healthz")
	if err != nil {
		t.Fatalf("plain HTTP request: %v", err)
	}
	_ = plain.Body.Close()
	if plain.StatusCode != http.StatusBadRequest {
		t.Fatalf("plain HTTP to the TLS port = %d, want 400", plain.StatusCode)
	}
}

func TestStartRefusesUnreadableKeyPair(t *testing.T) {
	cfg := config.Default()
	cfg.Gateway.ListenAddr = freeLoopbackAddr(t)
	cfg.Gateway.TLSCertFile = filepath.Join(t.TempDir(), "missing-cert.pem")
	cfg.Gateway.TLSKeyFile = filepath.Join(t.TempDir(), "missing-key.pem")
	errCh := startGateway(t, cfg)

	select {
	case err := <-errCh:
		if err == nil || errors.Is(err, http.ErrServerClosed) || !strings.Contains(err.Error(), "load TLS key pair") {
			t.Fatalf("Start error = %v, want a key pair load error", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Start did not fail on a missing key pair")
	}
	if ln, err := net.Listen("tcp", cfg.Gateway.ListenAddr); err != nil {
		t.Fatalf("the port is in use, so Start opened a listener before failing: %v", err)
	} else {
		_ = ln.Close()
	}
}
