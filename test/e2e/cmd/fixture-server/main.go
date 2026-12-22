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
	"os"
	"os/signal"
	"syscall"

	"github.com/eclipse-scintx/scintx/test/e2e"
)

const defaultAddr = "127.0.0.1:18081"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "fixture-server failed: %v\n", err)
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	addr := os.Getenv("SCINTX_FIXTURE_ADDR")
	if addr == "" {
		addr = defaultAddr
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	return e2e.ServeFixtures(ctx, ln)
}
