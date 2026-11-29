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
	"time"
)

// TestParseDigest checks the multipart "<algorithm>:<hex>" text field.
// The key rule: an empty field still gives a non-nil Digest. Then validation
// counts it as "provided" and rejects it. A nil result would let an empty
// digest field sent next to a purl slip through unnoticed.
func TestParseDigest(t *testing.T) {
	hex64 := strings.Repeat("a", 64)

	d := ParseDigest("sha256:" + hex64)
	if d == nil || d.Algorithm != "sha256" || d.Value != hex64 {
		t.Fatalf("unexpected result for a valid digest: %+v", d)
	}

	// Surrounding spaces are trimmed.
	if d := ParseDigest("  sha256:" + hex64 + "  "); d == nil || d.Value != hex64 {
		t.Fatalf("expected trimmed value, got %+v", d)
	}

	// Only the first colon splits, so the value keeps any later colon.
	if d := ParseDigest("sha256:ab:cd"); d == nil || d.Value != "ab:cd" {
		t.Fatalf("expected split on the first colon only, got %+v", d)
	}

	// No colon: the text becomes the algorithm and the value stays empty.
	if d := ParseDigest("sha256"); d == nil || d.Algorithm != "sha256" || d.Value != "" {
		t.Fatalf("unexpected result for text with no colon: %+v", d)
	}

	// Empty or blank input is never nil.
	for _, in := range []string{"", "   "} {
		d := ParseDigest(in)
		if d == nil {
			t.Fatalf("ParseDigest(%q) returned nil", in)
		}
		if *d != (Digest{}) {
			t.Fatalf("ParseDigest(%q) = %+v, want an empty Digest", in, *d)
		}
	}

	// An empty digest next to a purl must fail: that is two inputs.
	in := ArtifactInput{PURL: "pkg:npm/lodash@4.17.20", Digest: ParseDigest("")}
	if _, err := ValidateAndNormalizeArtifact(in, 1024); !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation for purl plus empty digest, got %v", err)
	}
}

func TestValidateAndNormalizeArtifact(t *testing.T) {
	// Empty artifact must fail validation.
	if _, err := ValidateAndNormalizeArtifact(ArtifactInput{}, 1024); err == nil {
		t.Fatal("expected error for empty artifact")
	}

	// Valid PURL normalizes cleanly.
	a, err := ValidateAndNormalizeArtifact(ArtifactInput{PURL: "pkg:NPM/lodash@4.17.20"}, 1024)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if a.PURL != "pkg:npm/lodash@4.17.20" {
		t.Fatalf("got %q, want pkg:npm/lodash@4.17.20", a.PURL)
	}
	// The client's spelling is kept, because it differs from the canonical form.
	if a.SubmittedPURL != "pkg:NPM/lodash@4.17.20" {
		t.Fatalf("SubmittedPURL = %q, want the purl as submitted", a.SubmittedPURL)
	}
	// A purl that is already canonical needs no second copy.
	if a, err = ValidateAndNormalizeArtifact(ArtifactInput{PURL: "pkg:npm/lodash@4.17.20"}, 1024); err != nil || a.SubmittedPURL != "" {
		t.Fatalf("expected no SubmittedPURL for a canonical purl, got %q (err %v)", a.SubmittedPURL, err)
	}
	// Only the server sets SubmittedPURL. A client that sends it is rejected.
	if _, err = ValidateAndNormalizeArtifact(ArtifactInput{PURL: "pkg:npm/lodash@4.17.20", SubmittedPURL: "pkg:npm/other@1.0.0"}, 1024); !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation for a client-sent submittedPurl, got %v", err)
	}

	// Valid SHA-256 digest succeeds and normalizes uppercase hex to lowercase.
	validDigest := &Digest{Algorithm: "SHA256", Value: strings.Repeat("A", 64)}
	a, err = ValidateAndNormalizeArtifact(ArtifactInput{Digest: validDigest}, 1024)
	if err != nil || a.Digest == nil || a.Digest.Algorithm != "sha256" || a.Digest.Value != strings.Repeat("a", 64) {
		t.Fatalf("unexpected digest validation result: %v, %+v", err, a.Digest)
	}

	// Invalid digest algorithm, length, or missing fields must fail.
	if _, err := ValidateAndNormalizeArtifact(ArtifactInput{Digest: &Digest{Algorithm: "md5", Value: "1234"}}, 1024); err == nil {
		t.Fatal("expected error for unsupported digest algorithm")
	}
	if _, err := ValidateAndNormalizeArtifact(ArtifactInput{Digest: &Digest{Algorithm: "sha256", Value: "1234"}}, 1024); err == nil {
		t.Fatal("expected error for short sha256 digest")
	}
	if _, err := ValidateAndNormalizeArtifact(ArtifactInput{Digest: &Digest{Algorithm: "sha256"}}, 1024); err == nil {
		t.Fatal("expected error for digest with empty value")
	}

	// Multiple artifact types must fail closed (exclusive artifact types only).
	if _, err := ValidateAndNormalizeArtifact(ArtifactInput{
		PURL:   "pkg:npm/lodash@4.17.20",
		Digest: validDigest,
	}, 1024); err == nil {
		t.Fatal("expected error when both purl and digest are supplied")
	}
}

// TestValidateUploadedContent covers the streamed upload path. It was split
// from the test above when uploads stopped being buffered in memory.
func TestValidateUploadedContent(t *testing.T) {
	validDigest := &Digest{Algorithm: "sha256", Value: strings.Repeat("a", 64)}
	contentBytes := []byte("hello world")
	sum := sha256.Sum256(contentBytes)
	expectedHex := hex.EncodeToString(sum[:])

	// An uploaded file is hashed as a stream. Validation then fills in
	// ContentMeta, strips MediaType parameters, and clears Upload.
	a, err := ValidateAndNormalizeArtifact(ArtifactInput{
		Upload: uploadOf(t, contentBytes, "hello.txt", "Text/Plain; charset=utf-8"),
	}, 1024)
	if err != nil {
		t.Fatalf("unexpected error for content: %v", err)
	}
	if a.ContentMeta == nil || a.ContentMeta.SizeBytes != 11 || a.ContentMeta.SHA256 != expectedHex {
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

	// Malicious filename or mediaType must fail closed.
	for _, badName := range []string{"../evil.tgz", "dir/evil.tgz", `dir\evil.tgz`, "evil\x00.tgz", "evil\r\n.tgz", "..", strings.Repeat("a", 256)} {
		if _, err := ValidateAndNormalizeArtifact(ArtifactInput{
			Upload: uploadOf(t, contentBytes, badName, ""),
		}, 1024); err == nil {
			t.Fatalf("expected filename %q to fail closed", badName)
		}
	}
	for _, badMT := range []string{"not a mime type", "application/json\r\nX-Evil: 1", strings.Repeat("a", 130)} {
		if _, err := ValidateAndNormalizeArtifact(ArtifactInput{
			Upload: uploadOf(t, contentBytes, "", badMT),
		}, 1024); err == nil {
			t.Fatalf("expected mediaType %q to fail closed", badMT)
		}
	}

	// Content together with a purl or a digest must fail closed.
	if _, err := ValidateAndNormalizeArtifact(ArtifactInput{
		PURL:   "pkg:npm/lodash@4.17.20",
		Upload: uploadOf(t, contentBytes, "", ""),
	}, 1024); err == nil {
		t.Fatal("expected error when both purl and content are supplied")
	}
	if _, err := ValidateAndNormalizeArtifact(ArtifactInput{
		Digest: validDigest,
		Upload: uploadOf(t, contentBytes, "", ""),
	}, 1024); err == nil {
		t.Fatal("expected error when both digest and content are supplied")
	}

	// Oversized content must fail, both while streaming and in validation.
	if _, _, err := HashContent(bytes.NewReader([]byte("too-long")), 4); !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation when the stream exceeds maxBytes, got %v", err)
	}
	if _, err := ValidateAndNormalizeArtifact(ArtifactInput{Upload: uploadOf(t, []byte("too-long"), "", "")}, 4); err == nil {
		t.Fatal("expected error when content exceeds maxBytes")
	}

	// An empty upload must fail closed.
	if _, err := ValidateAndNormalizeArtifact(ArtifactInput{Upload: uploadOf(t, nil, "empty.bin", "")}, 1024); err == nil {
		t.Fatal("expected error for an empty upload")
	}

	// A client must not supply server-computed content metadata. Before the
	// fix this object was silently dropped and the request was accepted.
	if _, err := ValidateAndNormalizeArtifact(ArtifactInput{
		PURL:        "pkg:npm/lodash@4.17.20",
		ContentMeta: &ContentMetadata{SHA256: expectedHex, SizeBytes: 11},
	}, 1024); !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation for client-supplied content metadata, got %v", err)
	}
}

// uploadOf hashes data the same way the HTTP handler does and returns the
// measured upload facts. The limit is large so the helper itself never fails.
func uploadOf(t *testing.T, data []byte, filename, mediaType string) *ContentMetadata {
	t.Helper()
	sum, size, err := HashContent(bytes.NewReader(data), 1<<20)
	if err != nil {
		t.Fatalf("HashContent failed: %v", err)
	}
	return &ContentMetadata{SHA256: sum, SizeBytes: size, Filename: filename, MediaType: mediaType}
}

func TestSubmissionStateMachineFailClosed(t *testing.T) {
	now := time.Now().UTC()
	var sub Submission

	// Cannot jump directly from empty to running or completed.
	if err := sub.TransitionTo(SubmissionRunning, "", now); err == nil {
		t.Fatal("expected error transitioning new submission directly to running")
	}

	// Valid progression: "" -> accepted -> running -> completed.
	if err := sub.TransitionTo(SubmissionAccepted, "", now); err != nil {
		t.Fatalf("TransitionTo(accepted) failed: %v", err)
	}
	if err := sub.TransitionTo(SubmissionRunning, "", now); err != nil {
		t.Fatalf("TransitionTo(running) failed: %v", err)
	}
	if err := sub.TransitionTo(SubmissionCompleted, "", now); err != nil {
		t.Fatalf("TransitionTo(completed) failed: %v", err)
	}

	// Terminal state cannot transition to failed or running.
	if err := sub.TransitionTo(SubmissionFailed, "err", now); err == nil {
		t.Fatal("expected error transitioning from completed to failed")
	}
	if err := sub.TransitionTo(SubmissionRunning, "", now); err == nil {
		t.Fatal("expected error transitioning from completed to running")
	}

	// "partial" is a terminal state that is reachable from "running" only.
	var partial Submission
	_ = partial.TransitionTo(SubmissionAccepted, "", now)
	if err := partial.TransitionTo(SubmissionPartial, "", now); err == nil {
		t.Fatal("expected error transitioning from accepted to partial")
	}
	_ = partial.TransitionTo(SubmissionRunning, "", now)
	if err := partial.TransitionTo(SubmissionPartial, "", now); err != nil {
		t.Fatalf("TransitionTo(partial) failed: %v", err)
	}
	if !partial.Status.IsTerminal() || partial.CompletedAt == nil || partial.Error != "" {
		t.Fatalf("expected a terminal partial submission with completedAt and no error, got %+v", partial)
	}
	if err := partial.TransitionTo(SubmissionCompleted, "", now); err == nil {
		t.Fatal("expected error transitioning from partial to completed")
	}
}
