// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

// TestValidateUploadedContent covers the streamed upload path.
func TestValidateUploadedContent(t *testing.T) {
	validDigest := &Digest{Algorithm: "sha256", Value: strings.Repeat("a", digestHexLen[digestSHA256])}
	contentBytes := []byte("hello world")
	sum := sha256.Sum256(contentBytes)
	expectedHex := hex.EncodeToString(sum[:])

	// An uploaded file is hashed as a stream. Validation then fills in
	// ContentMeta, strips MediaType parameters, and clears Upload.
	t.Run("valid upload gives clean public metadata", func(t *testing.T) {
		a, err := ValidateAndNormalizeArtifact(ArtifactInput{
			Upload: uploadOf(t, contentBytes, "hello.txt", "Text/Plain; charset=utf-8"),
		}, testMaxBytes)
		if err != nil {
			t.Fatalf("unexpected error for content: %v", err)
		}
		if a.ContentMeta == nil || a.ContentMeta.SizeBytes != int64(len(contentBytes)) || a.ContentMeta.SHA256 != expectedHex {
			t.Fatalf("expected populated ContentMeta, got %+v", a)
		}
		if a.ContentMeta.MediaType != "text/plain" {
			t.Fatalf("expected canonical mediaType text/plain, got %q", a.ContentMeta.MediaType)
		}
		if a.Upload != nil {
			t.Fatal("expected raw Upload facts to be cleared after validation")
		}
		if a.PURL != "" || a.Digest != nil {
			t.Fatalf("expected exclusive content artifact without purl/digest, got %+v", a)
		}
	})

	t.Run("malicious filename is rejected", func(t *testing.T) {
		tooLong := strings.Repeat("a", MaxFilenameLength+1)
		for _, badName := range []string{"../evil.tgz", "dir/evil.tgz", `dir\evil.tgz`, "evil\x00.tgz", "evil\r\n.tgz", "..", tooLong} {
			in := ArtifactInput{Upload: uploadOf(t, contentBytes, badName, "")}
			if _, err := ValidateAndNormalizeArtifact(in, testMaxBytes); err == nil {
				t.Fatalf("expected filename %q to fail closed", badName)
			}
		}
	})

	t.Run("malicious mediaType is rejected", func(t *testing.T) {
		tooLong := strings.Repeat("a", MaxMediaTypeLength+2)
		for _, badMT := range []string{"not a mime type", "application/json\r\nX-Evil: 1", tooLong} {
			in := ArtifactInput{Upload: uploadOf(t, contentBytes, "", badMT)}
			if _, err := ValidateAndNormalizeArtifact(in, testMaxBytes); err == nil {
				t.Fatalf("expected mediaType %q to fail closed", badMT)
			}
		}
	})

	t.Run("content together with purl is rejected", func(t *testing.T) {
		in := ArtifactInput{PURL: lodashPurl, Upload: uploadOf(t, contentBytes, "", "")}
		if _, err := ValidateAndNormalizeArtifact(in, testMaxBytes); err == nil {
			t.Fatal("expected error when both purl and content are supplied")
		}
	})

	t.Run("content together with digest is rejected", func(t *testing.T) {
		in := ArtifactInput{Digest: validDigest, Upload: uploadOf(t, contentBytes, "", "")}
		if _, err := ValidateAndNormalizeArtifact(in, testMaxBytes); err == nil {
			t.Fatal("expected error when both digest and content are supplied")
		}
	})

	// The limit is checked twice: while streaming and again in validation.
	t.Run("oversized content is rejected", func(t *testing.T) {
		tooLong := []byte("too-long")
		const limit = 4
		if _, _, err := HashContent(bytes.NewReader(tooLong), limit); !errors.Is(err, ErrValidation) {
			t.Fatalf("expected ErrValidation when the stream exceeds maxBytes, got %v", err)
		}
		if _, err := ValidateAndNormalizeArtifact(ArtifactInput{Upload: uploadOf(t, tooLong, "", "")}, limit); err == nil {
			t.Fatal("expected error when content exceeds maxBytes")
		}
	})

	t.Run("empty upload is rejected", func(t *testing.T) {
		in := ArtifactInput{Upload: uploadOf(t, nil, "empty.bin", "")}
		if _, err := ValidateAndNormalizeArtifact(in, testMaxBytes); err == nil {
			t.Fatal("expected error for an empty upload")
		}
	})

	t.Run("client-supplied content metadata is rejected", func(t *testing.T) {
		in := ArtifactInput{
			PURL:        lodashPurl,
			ContentMeta: &ContentMetadata{SHA256: expectedHex, SizeBytes: int64(len(contentBytes))},
		}
		if _, err := ValidateAndNormalizeArtifact(in, testMaxBytes); !errors.Is(err, ErrValidation) {
			t.Fatalf("expected ErrValidation for client-supplied content metadata, got %v", err)
		}
	})
}

// uploadOf hashes data the same way the HTTP handler does and returns the
// measured upload facts.
func uploadOf(t *testing.T, data []byte, filename, mediaType string) *ContentMetadata {
	t.Helper()
	// Far larger than any fixture, so the helper itself never hits the limit.
	const hashLimit = 1 << 20
	sum, size, err := HashContent(bytes.NewReader(data), hashLimit)
	if err != nil {
		t.Fatalf("HashContent failed: %v", err)
	}
	return &ContentMetadata{SHA256: sum, SizeBytes: size, Filename: filename, MediaType: mediaType}
}
