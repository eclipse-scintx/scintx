// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package adapter

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"testing"
	"time"
)

func TestWithClientTimeout(t *testing.T) {
	t.Run("a client timeout becomes a deadline", func(t *testing.T) {
		ctx, cancel := WithClientTimeout(context.Background(), &http.Client{Timeout: time.Minute})
		defer cancel()
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("expected a deadline from the client timeout")
		}
	})
	for name, client := range map[string]*http.Client{"no client": nil, "no timeout": {}} {
		t.Run(name+" leaves the context unchanged", func(t *testing.T) {
			ctx, cancel := WithClientTimeout(context.Background(), client)
			defer cancel()
			if _, ok := ctx.Deadline(); ok {
				t.Fatal("expected no deadline")
			}
		})
	}
}

func TestReadLimitedBody(t *testing.T) {
	read := func(size int) ([]byte, error) {
		return ReadLimitedBody("OSV", "/v1/query", bytes.NewReader(make([]byte, size)))
	}
	t.Run("a body of exactly the limit is read", func(t *testing.T) {
		if raw, err := read(MaxResponseBytes); err != nil || len(raw) != MaxResponseBytes {
			t.Fatalf("got %d bytes, err=%v", len(raw), err)
		}
	})
	t.Run("a larger body is refused", func(t *testing.T) {
		_, err := read(MaxResponseBytes + 1)
		var ae *AdapterError
		if !errors.As(err, &ae) || ae.Code != ErrMalformedResponse || ae.Retryable ||
			ae.Message != "OSV response exceeded maximum allowed size" {
			t.Fatalf("expected non-retryable ErrMalformedResponse, got %v", err)
		}
	})
}

func TestCapRetryAfter(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	fits := &AdapterError{Code: ErrRateLimited, Message: "slow down", Retryable: true, RetryAfter: 2 * time.Second}
	if _ = CapRetryAfter(ctx, fits); !fits.Retryable {
		t.Fatal("expected RetryAfter within deadline to stay retryable")
	}

	exceeds := &AdapterError{Code: ErrRateLimited, Message: "come back later", Retryable: true, RetryAfter: 30 * time.Second}
	if _ = CapRetryAfter(ctx, exceeds); exceeds.Retryable {
		t.Fatal("expected RetryAfter exceeding deadline to become non-retryable")
	}
}
