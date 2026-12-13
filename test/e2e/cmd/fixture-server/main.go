// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

// Command fixture-server serves recorded OSV and OSS Index responses for
// offline demonstrations.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/eclipse-scintx/scintx/test/e2e"
)

func main() {
	addr := os.Getenv("SCINTX_FIXTURE_ADDR")
	if addr == "" {
		addr = "127.0.0.1:18081"
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := e2e.ServeFixtures(ctx, addr); err != nil {
		fmt.Fprintf(os.Stderr, "fixture-server failed: %v\n", err)
		os.Exit(1)
	}
}
