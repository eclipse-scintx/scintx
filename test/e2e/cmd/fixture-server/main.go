// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

// Command fixture-server serves recorded OSV and OSS Index fixtures for
// offline demonstrations.
package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/eclipse-scintx/scintx/test/e2e"
)

const defaultAddr = "127.0.0.1:18081"

func main() {
	if len(os.Args) > 1 {
		if os.Args[1] != "health" || len(os.Args) > 2 {
			fmt.Fprintf(os.Stderr, "usage: fixture-server [health]\n")
			os.Exit(2)
		}
		if err := runHealth(); err != nil {
			fmt.Fprintf(os.Stderr, "health probe failed: %v\n", err)
			os.Exit(1)
		}
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "fixture-server failed: %v\n", err)
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", listenAddr())
	if err != nil {
		return err
	}
	return e2e.ServeFixtures(ctx, ln)
}

func listenAddr() string {
	addr := strings.TrimSpace(os.Getenv("SCINTX_FIXTURE_ADDR"))
	if addr == "" {
		return defaultAddr
	}
	return addr
}

// healthzURL turns the listen address into the URL of the local /healthz
// endpoint. Wildcard bind addresses cannot be dialed, so they become 127.0.0.1.
func healthzURL(addr string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		addr = defaultAddr
	}
	if host, port, err := net.SplitHostPort(addr); err == nil {
		if host == "" || host == "0.0.0.0" || host == "::" {
			addr = net.JoinHostPort("127.0.0.1", port)
		}
	} else if strings.HasPrefix(addr, ":") {
		addr = "127.0.0.1" + addr
	}
	return "http://" + addr + "/healthz"
}

// runHealth probes /healthz so a distroless container can run a HEALTHCHECK
// without curl or a shell.
func runHealth() error {
	target := healthzURL(listenAddr())
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s returned HTTP %d", target, resp.StatusCode)
	}
	return nil
}
