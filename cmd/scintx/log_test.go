// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package main

import (
	"bytes"
	"log/slog"
	"os"
	"strings"
	"sync"
	"testing"
)

func TestColorHandlerColorsOnlyTheLevel(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(&colorHandler{w: &buf, mu: &sync.Mutex{}, color: true})
	logger.Debug("hidden")
	logger.Info("listening", "address", "127.0.0.1:8080")
	logger.Warn("no token")
	logger.Error("open failed", "path", "my file")

	got := buf.String()
	if strings.Contains(got, "hidden") {
		t.Fatalf("debug was logged:\n%s", got)
	}
	for _, want := range []string{
		"\033[32mINFO\033[0m listening address=127.0.0.1:8080",
		"\033[33mWARN\033[0m no token",
		"\033[31mERROR\033[0m open failed path=\"my file\"",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in\n%s", want, got)
		}
	}
}

func TestColorHandlerStaysPlainWhenColorIsOff(t *testing.T) {
	var buf bytes.Buffer
	slog.New(&colorHandler{w: &buf, mu: &sync.Mutex{}}).Info("listening", "address", "127.0.0.1:8080")
	got := buf.String()
	if strings.Contains(got, "\033") {
		t.Fatalf("plain handler wrote an escape: %q", got)
	}
	if !strings.Contains(got, "INFO listening address=127.0.0.1:8080") {
		t.Fatalf("got %q", got)
	}
}

func TestUseColorHonorsNoColorAndDumbTerm(t *testing.T) {
	real := isTerminal
	t.Cleanup(func() { isTerminal = real })
	isTerminal = func(uintptr) bool { return true }
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "xterm")
	if !useColor(os.Stderr) {
		t.Fatal("a terminal should get color")
	}
	if useColor(&bytes.Buffer{}) {
		t.Fatal("a non-file writer is not a terminal")
	}
	t.Run("NO_COLOR", func(t *testing.T) {
		t.Setenv("NO_COLOR", "1")
		if useColor(os.Stderr) {
			t.Fatal("NO_COLOR should disable color")
		}
	})
	t.Run("TERM=dumb", func(t *testing.T) {
		t.Setenv("NO_COLOR", "")
		t.Setenv("TERM", "dumb")
		if useColor(os.Stderr) {
			t.Fatal("TERM=dumb should disable color")
		}
	})
}
