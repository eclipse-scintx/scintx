// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package server

import (
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"strings"

	"github.com/eclipse-scintx/scintx/api"
	"github.com/eclipse-scintx/scintx/internal/blob"
)

// This file parses multipart/form-data submissions.

// maxTextFieldBytes caps the "purl" and "digest" text fields. A text field
// may be as large as a JSON body, so both request forms accept the same
// Package URLs. A Package URL has no length limit of its own.
const maxTextFieldBytes = maxJSONBodyBytes

// multipartFramingBytes is the room a multipart body gets on top of the
// file limit, for the part headers and boundaries. The sum is a hard cap on
// the whole request body.
const multipartFramingBytes = 1 << 20

// parseMultipartSubmission reads a multipart/form-data submission as a stream.
//
// It reads the parts one by one instead of calling r.ParseMultipartForm and
// r.FormValue. That enforces three rules:
//
//  1. Only the request body is read. r.FormValue also reads the URL query
//     string, so "?purl=..." could override the body field and skip the
//     unknown-field check.
//  2. Each field may appear once. A repeated field is an error, so the
//     gateway never guesses which value wins.
//  3. The file is never held in memory. It is hashed as it streams by, and
//     each upload uses one small copy buffer, however large the file is.
//     That keeps memory flat when many uploads arrive at once.
//
// The file is also written to blob storage as it streams by, so a provider
// adapter can read it later.
func (s *Server) parseMultipartSubmission(w http.ResponseWriter, r *http.Request) (createSubmissionRequest, error) {
	maxBytes := s.cfg.Gateway.MaxContentBytes
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes+multipartFramingBytes)
	reader, err := r.MultipartReader()
	if err != nil {
		return createSubmissionRequest{}, err
	}

	// staged is the upload being written to blob storage. Unless parsing
	// succeeds, the deferred Discard deletes it. This covers every error
	// return below, such as an oversized file or a client that disconnects.
	var staged blob.Upload
	parsed := false
	defer func() {
		if !parsed && staged != nil {
			staged.Discard()
		}
	}()

	var req createSubmissionRequest
	var formMediaType string
	seen := map[string]bool{}
	for {
		part, err := reader.NextPart()
		if errors.Is(err, io.EOF) {
			if formMediaType != "" {
				if req.Artifact.Upload == nil {
					return createSubmissionRequest{}, fmt.Errorf("%w: multipart field \"mediaType\" requires a \"content\" file part", api.ErrValidation)
				}
				if req.Artifact.Upload.MediaType == "" || req.Artifact.Upload.MediaType == "application/octet-stream" {
					req.Artifact.Upload.MediaType = formMediaType
				}
			}
			// Hand the staged upload to the caller, who now owns it.
			parsed = true
			req.content = staged
			return req, nil
		}
		if err != nil {
			return createSubmissionRequest{}, err
		}
		name := part.FormName()
		// Fail closed on a repeated field instead of guessing which one wins.
		if seen[name] {
			return createSubmissionRequest{}, fmt.Errorf("duplicate multipart field %q", name)
		}
		seen[name] = true

		isFile := part.FileName() != ""
		switch {
		case name == "purl" && !isFile:
			req.Artifact.PURL, err = readTextField(part, name)
			// An empty purl field is an error (see empty_fields.go). An
			// empty digest field is rejected too: api.ParseDigest sees to
			// that below.
			if err == nil && isBlank(req.Artifact.PURL) {
				err = errEmptyField(name)
			}
		case name == "digest" && !isFile:
			var rawDigest string
			rawDigest, err = readTextField(part, name)
			if err == nil {
				// Convert the "<algorithm>:<hex>" text field into the structured
				// Digest model (#68, #70). Validation runs next in SubmitWithPolicy.
				req.Artifact.Digest = api.ParseDigest(rawDigest)
			}
		case name == "policy" && !isFile:
			req.Policy, err = readTextField(part, name)
			if err == nil && isBlank(req.Policy) {
				err = errEmptyField(name)
			}
		case name == "mediaType" && !isFile:
			formMediaType, err = readTextField(part, name)
			if err == nil && isBlank(formMediaType) {
				err = errEmptyField(name)
			}
			// Check it here, because it is not used when the file part names
			// its own type.
			if err == nil {
				_, err = api.ValidateMediaType(strings.TrimSpace(formMediaType))
			}
		case name == "content" && isFile:
			// The staging file is created only here. A request without a
			// file never touches the disk. The duplicate check above makes
			// sure this runs at most once per request.
			staged, err = s.orchestrator.NewUpload()
			if err == nil {
				req.Artifact.Upload, err = storeUploadPart(part, maxBytes, staged)
			}
		default:
			// Fail closed on any unknown form field or file part name.
			err = fmt.Errorf("unknown multipart field %q", name)
		}
		if err != nil {
			return createSubmissionRequest{}, err
		}
	}
}

// readTextField reads one small text field and rejects an oversized value.
// It reads one byte past the cap so it can tell "exactly at the cap" from
// "too long" without reading an unbounded amount.
func readTextField(part *multipart.Part, name string) (string, error) {
	data, err := io.ReadAll(io.LimitReader(part, maxTextFieldBytes+1))
	if err != nil {
		return "", err
	}
	if len(data) > maxTextFieldBytes {
		return "", fmt.Errorf("multipart field %q exceeds %d bytes", name, maxTextFieldBytes)
	}
	return string(data), nil
}

// storeUploadPart streams the uploaded file through SHA-256 and returns what
// was measured. The filename and media type are still untrusted here. They
// are checked later by api.ValidateAndNormalizeArtifact.
//
// It also writes the file to staged. The TeeReader does this: every chunk
// that the hash reads from the request is written to staged first. So the
// hash and the stored bytes always match, and the file is read only once.
//
// HashContent stops reading at maxBytes+1, so an oversized upload can never
// write more than that to disk.
func storeUploadPart(part *multipart.Part, maxBytes int64, staged io.Writer) (*api.ContentMetadata, error) {
	sum, size, err := api.HashContent(io.TeeReader(part, staged), maxBytes)
	if err != nil {
		return nil, err
	}
	return &api.ContentMetadata{
		SHA256:    sum,
		SizeBytes: size,
		Filename:  part.FileName(),
		MediaType: part.Header.Get("Content-Type"),
	}, nil
}
