// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package adapter

import (
	"context"
	"errors"
	"io"
	"net/http"
	"time"
)

// This file holds the limits that every provider adapter puts on a call to
// its upstream API: how long one evaluation may take and how large one
// response may be.

// MaxResponseBytes bounds the size of one upstream HTTP response body
// (16 MiB), so a misbehaving server cannot exhaust gateway memory.
const MaxResponseBytes = 16 * 1024 * 1024

// WithClientTimeout bounds a whole evaluation by the timeout of client. The
// timeout of an http.Client covers one request only. An evaluation can send
// several requests (pages, fallback queries, record fetches), and together
// they must not take longer than that timeout (#94, #97).
//
// The caller must call the returned cancel function. When client has no
// timeout, ctx is returned unchanged.
func WithClientTimeout(ctx context.Context, client *http.Client) (context.Context, context.CancelFunc) {
	if client == nil || client.Timeout <= 0 {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, client.Timeout)
}

// ReadLimitedBody reads the body of an upstream response. A body larger than
// MaxResponseBytes is refused with ErrMalformedResponse. A failed read is
// classified by ClassifyTransportError. providerName and endpoint are used
// in the error message. The caller closes the body.
func ReadLimitedBody(providerName, endpoint string, body io.Reader) ([]byte, error) {
	// Read one byte more than the limit, to tell a body of exactly the
	// limit from a larger one.
	raw, err := io.ReadAll(io.LimitReader(body, MaxResponseBytes+1))
	if err != nil {
		return nil, ClassifyTransportError(providerName, endpoint, err)
	}
	if len(raw) > MaxResponseBytes {
		return nil, &AdapterError{
			Code:    ErrMalformedResponse,
			Message: providerName + " response exceeded maximum allowed size",
		}
	}
	return raw, nil
}

// CapRetryAfter marks a retryable AdapterError as non-retryable when its
// RetryAfter wait would exceed the deadline of ctx (#74).
func CapRetryAfter(ctx context.Context, err error) error {
	var ae *AdapterError
	if !errors.As(err, &ae) || ae == nil || !ae.Retryable || ae.RetryAfter <= 0 {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok && time.Now().Add(ae.RetryAfter).After(deadline) {
		ae.Retryable = false
	}
	return err
}
