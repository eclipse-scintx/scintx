// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package api

import (
	"errors"
	"strings"
	"testing"
)

// testMaxBytes is the upload size limit the tests pass to validation. It is
// larger than every test fixture, so it only matters where a test says so.
const testMaxBytes = 1024

// lodashPurl is a canonical purl used wherever a test needs any valid one.
const lodashPurl = "pkg:npm/lodash@4.17.20"

// TestParseDigest checks the multipart "<algorithm>:<hex>" text field.
// The key rule: an empty field still gives a non-nil Digest. Then validation
// counts it as "provided" and rejects it. A nil result would let an empty
// digest field sent next to a purl slip through unnoticed.
func TestParseDigest(t *testing.T) {
	hex64 := strings.Repeat("a", digestHexLen[digestSHA256])

	tests := []struct {
		name string
		in   string
		want Digest
	}{
		{"valid digest", "sha256:" + hex64, Digest{Algorithm: "sha256", Value: hex64}},
		{"surrounding spaces are trimmed", "  sha256:" + hex64 + "  ", Digest{Algorithm: "sha256", Value: hex64}},
		{"only the first colon splits", "sha256:ab:cd", Digest{Algorithm: "sha256", Value: "ab:cd"}},
		{"no colon gives an algorithm and no value", "sha256", Digest{Algorithm: "sha256"}},
		{"empty input is never nil", "", Digest{}},
		{"blank input is never nil", "   ", Digest{}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := ParseDigest(tc.in)
			if d == nil {
				t.Fatalf("ParseDigest(%q) returned nil", tc.in)
			}
			if *d != tc.want {
				t.Fatalf("ParseDigest(%q) = %+v, want %+v", tc.in, *d, tc.want)
			}
		})
	}

	// A purl plus a digest is two inputs, also when the digest is empty.
	t.Run("empty digest next to a purl is rejected", func(t *testing.T) {
		in := ArtifactInput{PURL: lodashPurl, Digest: ParseDigest("")}
		if _, err := ValidateAndNormalizeArtifact(in, testMaxBytes); !errors.Is(err, ErrValidation) {
			t.Fatalf("expected ErrValidation for purl plus empty digest, got %v", err)
		}
	})
}

func TestValidateAndNormalizeArtifact(t *testing.T) {
	const upperTypePurl = "pkg:NPM/lodash@4.17.20"
	validDigest := &Digest{Algorithm: "SHA256", Value: strings.Repeat("A", digestHexLen[digestSHA256])}

	t.Run("empty artifact is rejected", func(t *testing.T) {
		if _, err := ValidateAndNormalizeArtifact(ArtifactInput{}, testMaxBytes); err == nil {
			t.Fatal("expected error for empty artifact")
		}
	})

	t.Run("purl is made canonical and the submitted spelling is kept", func(t *testing.T) {
		a, err := ValidateAndNormalizeArtifact(ArtifactInput{PURL: upperTypePurl}, testMaxBytes)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if a.PURL != lodashPurl {
			t.Fatalf("got %q, want %s", a.PURL, lodashPurl)
		}
		if a.SubmittedPURL != upperTypePurl {
			t.Fatalf("SubmittedPURL = %q, want the purl as submitted", a.SubmittedPURL)
		}
	})

	t.Run("canonical purl needs no submitted copy", func(t *testing.T) {
		a, err := ValidateAndNormalizeArtifact(ArtifactInput{PURL: lodashPurl}, testMaxBytes)
		if err != nil || a.SubmittedPURL != "" {
			t.Fatalf("expected no SubmittedPURL for a canonical purl, got %q (err %v)", a.SubmittedPURL, err)
		}
	})

	// Only the server sets SubmittedPURL.
	t.Run("client-sent submittedPurl is rejected", func(t *testing.T) {
		in := ArtifactInput{PURL: lodashPurl, SubmittedPURL: "pkg:npm/other@1.0.0"}
		if _, err := ValidateAndNormalizeArtifact(in, testMaxBytes); !errors.Is(err, ErrValidation) {
			t.Fatalf("expected ErrValidation for a client-sent submittedPurl, got %v", err)
		}
	})

	t.Run("digest is lowercased", func(t *testing.T) {
		a, err := ValidateAndNormalizeArtifact(ArtifactInput{Digest: validDigest}, testMaxBytes)
		if err != nil || a.Digest == nil || a.Digest.Algorithm != "sha256" || a.Digest.Value != strings.ToLower(validDigest.Value) {
			t.Fatalf("unexpected digest validation result: %v, %+v", err, a.Digest)
		}
	})

	badDigests := []struct {
		name   string
		digest Digest
	}{
		{"unsupported digest algorithm is rejected", Digest{Algorithm: "md5", Value: "1234"}},
		{"short sha256 digest is rejected", Digest{Algorithm: "sha256", Value: "1234"}},
		{"digest with empty value is rejected", Digest{Algorithm: "sha256"}},
	}
	for _, tc := range badDigests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ValidateAndNormalizeArtifact(ArtifactInput{Digest: &tc.digest}, testMaxBytes); err == nil {
				t.Fatalf("expected error for digest %+v", tc.digest)
			}
		})
	}

	// Artifact types are exclusive.
	t.Run("purl together with digest is rejected", func(t *testing.T) {
		in := ArtifactInput{PURL: lodashPurl, Digest: validDigest}
		if _, err := ValidateAndNormalizeArtifact(in, testMaxBytes); err == nil {
			t.Fatal("expected error when both purl and digest are supplied")
		}
	})
}
