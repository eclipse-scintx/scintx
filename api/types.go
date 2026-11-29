// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package api

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
)

// ErrValidation is the sentinel error wrapped by all artifact input validation
// failures so HTTP handlers can distinguish 422 validation errors from 500
// storage failures.
var ErrValidation = errors.New("validation failed")

// SchemaVersionV1 is the current public Eclipse SCINTX payload schema version.
const SchemaVersionV1 = "1"

// DefaultMaxContentBytes is the default 64 MiB limit for raw artifact uploads.
const DefaultMaxContentBytes int64 = 64 * 1024 * 1024

// ArtifactInput represents the submitted artifact for evaluation.
// Exactly one of PURL, Digest, or an uploaded file must be supplied
// (exclusive artifact types).
type ArtifactInput struct {
	PURL string `json:"purl,omitempty"`
	// SubmittedPURL is the purl exactly as the client wrote it. Only the
	// server sets it, and only when the canonical form in PURL is a
	// different string. A client that sends it is rejected.
	//
	// It exists because canonical form can lose letter case: types such as
	// vscode-extension are not case sensitive, so PURL is lowercase. Some
	// providers still compare names case sensitively. Their conformance
	// layer needs the spelling the client used (OSV-2 in
	// docs/CONFORMANCE.md). Everything else must use PURL.
	SubmittedPURL string `json:"submittedPurl,omitempty"`
	// Digest holds a structured hash algorithm and hex value (#68, #70).
	// Using a struct instead of a single "<algorithm>:<hex>" string lets
	// policies and provider adapters inspect both fields without string parsing.
	Digest *Digest `json:"digest,omitempty"`

	// Upload holds what the server measured while streaming an uploaded file
	// (see HashContent). It is tagged json:"-" so a client can never set it.
	//
	// It holds no file bytes. Only the hash and size are kept, so the upload
	// is never buffered in memory.
	Upload *ContentMetadata `json:"-"`

	// ContentMeta is the validated, public form of Upload. Only the server
	// fills it in. It keeps its JSON tag because stored submissions are read
	// back through it, but it is rejected when a client sends it.
	// The JSON name "contentMeta" follows #70.
	ContentMeta *ContentMetadata `json:"contentMeta,omitempty"`

	// OpenContent opens a read stream to the uploaded artifact bytes when
	// ContentMeta is present (#70). It is tagged json:"-" because it is an
	// in-memory callback attached by the worker when running an adapter.
	OpenContent func() (io.ReadCloser, error) `json:"-"`
}

// Digest represents a cryptographic hash algorithm and value (#68, #70).
type Digest struct {
	Algorithm string `json:"algorithm"`
	Value     string `json:"value"`
}

// ParseDigest splits a "<algorithm>:<hex>" string from a multipart form field
// into a Digest struct. ValidateDigest checks the returned struct afterward.
//
// It always returns a non-nil Digest so that an empty "digest" form field is
// still counted as a provided field and rejected by validation (instead of
// being silently ignored when sent alongside a purl).
func ParseDigest(s string) *Digest {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return &Digest{}
	}
	parts := strings.SplitN(trimmed, ":", 2)
	if len(parts) != 2 {
		return &Digest{Algorithm: trimmed}
	}
	return &Digest{
		Algorithm: parts[0],
		Value:     parts[1],
	}
}

// ValidateAndNormalizeArtifact validates the submitted artifact fields and
// enforces that exactly one artifact form (purl, digest, or content) is
// supplied. It fails closed wrapping ErrValidation if zero or multiple
// artifact types are provided, or if any field is malformed.
func ValidateAndNormalizeArtifact(in ArtifactInput, maxBytes int64) (ArtifactInput, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxContentBytes
	}
	// A client must not hand us "contentMeta" metadata in JSON. The server
	// computes it from real bytes. Dropping the object silently would let a
	// request look like it carried content when it did not.
	if in.ContentMeta != nil {
		return ArtifactInput{}, fmt.Errorf("%w: content metadata is computed by the server; upload the file with multipart/form-data", ErrValidation)
	}
	// The same goes for "submittedPurl". The server derives it from "purl".
	if in.SubmittedPURL != "" {
		return ArtifactInput{}, fmt.Errorf("%w: submittedPurl is set by the server; send only purl", ErrValidation)
	}
	out := ArtifactInput{
		PURL: strings.TrimSpace(in.PURL),
	}

	providedCount := 0
	if out.PURL != "" {
		providedCount++
	}
	if in.Digest != nil {
		out.Digest = &Digest{
			Algorithm: strings.ToLower(strings.TrimSpace(in.Digest.Algorithm)),
			Value:     strings.ToLower(strings.TrimSpace(in.Digest.Value)),
		}
		providedCount++
	}
	if in.Upload != nil {
		providedCount++
	}
	if providedCount != 1 {
		return ArtifactInput{}, fmt.Errorf("%w: artifact requires exactly one of purl, digest, or content", ErrValidation)
	}

	if out.PURL != "" {
		canonical, err := CanonicalPurl(out.PURL)
		if err != nil {
			return ArtifactInput{}, fmt.Errorf("%w: invalid purl: %w", ErrValidation, err)
		}
		// Keep the client's spelling next to the canonical form, but only
		// when the two differ. See the SubmittedPURL field comment.
		if canonical != out.PURL {
			out.SubmittedPURL = out.PURL
		}
		out.PURL = canonical
	}

	if out.Digest != nil {
		if err := ValidateDigest(*out.Digest); err != nil {
			return ArtifactInput{}, err
		}
	}

	if in.Upload != nil {
		upload := *in.Upload
		upload.Filename = strings.TrimSpace(upload.Filename)
		upload.MediaType = strings.TrimSpace(upload.MediaType)
		meta, err := validateUpload(upload, maxBytes)
		if err != nil {
			return ArtifactInput{}, err
		}
		// Only the clean public metadata leaves this function. out.Upload
		// stays nil, so the raw measured values are not carried any further.
		out.ContentMeta = meta
	}

	return out, nil
}

// digestSHA256 is the algorithm of the digest the server computes for an
// uploaded file.
const digestSHA256 = "sha256"

// digestHexLen maps each supported digest algorithm to the length of its
// value in hexadecimal characters.
var digestHexLen = map[string]int{
	digestSHA256: 64,
	"sha384":     96,
	"sha512":     128,
}

// ValidateDigest verifies that a Digest struct uses a supported algorithm
// (a key of digestHexLen) and valid hexadecimal characters of the right length.
func ValidateDigest(d Digest) error {
	alg := strings.ToLower(strings.TrimSpace(d.Algorithm))
	val := strings.ToLower(strings.TrimSpace(d.Value))
	if alg == "" || val == "" {
		return fmt.Errorf("%w: invalid digest: both algorithm and value are required", ErrValidation)
	}
	expectedLen, supported := digestHexLen[alg]
	if !supported {
		return fmt.Errorf("%w: unsupported digest algorithm %q", ErrValidation, alg)
	}
	if len(val) != expectedLen {
		return fmt.Errorf("%w: invalid %s digest length: got %d hex chars, want %d", ErrValidation, alg, len(val), expectedLen)
	}
	if _, err := hex.DecodeString(val); err != nil {
		return fmt.Errorf("%w: invalid digest hex in %s:%s: %w", ErrValidation, alg, val, err)
	}
	return nil
}
