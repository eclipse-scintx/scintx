// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package main

import "testing"

func TestHealthzURL(t *testing.T) {
	tests := []struct {
		name string
		addr string
		want string
	}{
		{name: "empty uses the default listen address", addr: "", want: "http://127.0.0.1:18081/healthz"},
		{name: "loopback stays loopback", addr: "127.0.0.1:18081", want: "http://127.0.0.1:18081/healthz"},
		{name: "wildcard IPv4 becomes loopback", addr: "0.0.0.0:8081", want: "http://127.0.0.1:8081/healthz"},
		{name: "empty host becomes loopback", addr: ":8081", want: "http://127.0.0.1:8081/healthz"},
		{name: "wildcard IPv6 becomes loopback", addr: "[::]:8081", want: "http://127.0.0.1:8081/healthz"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := healthzURL(tt.addr); got != tt.want {
				t.Fatalf("healthzURL(%q) = %q, want %q", tt.addr, got, tt.want)
			}
		})
	}
}
