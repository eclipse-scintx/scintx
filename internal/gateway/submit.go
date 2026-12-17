// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package gateway

import (
	"context"
	"errors"
	"time"

	"github.com/eclipse-scintx/scintx/api"
	"github.com/eclipse-scintx/scintx/internal/blob"
)

// This file holds the two ways to create a submission.

// rowWriteTimeout bounds the write of a new submission row. It must stay
// well below defaultOrphanGrace: a sweep that finds no row for a blob older
// than the grace deletes the blob, so no row may land after that.
const rowWriteTimeout = time.Minute

// Submit validates an artifact, persists a Submission in "accepted" state,
// and wakes an idle worker to claim and execute it immediately.
//
// It is for artifacts named by purl or digest only. An uploaded file goes
// through SubmitWithContent.
func (o *Orchestrator) Submit(ctx context.Context, artifact api.ArtifactInput) (api.Submission, error) {
	return o.SubmitWithContent(ctx, artifact, nil)
}

// SubmitWithContent is Submit for an artifact that may come with uploaded
// bytes. content is the staged upload from NewUpload. It is nil when the
// artifact has no upload.
//
// This call takes ownership of content. On success the bytes are stored
// under the new submission ID. The caller never has to clean up: an error
// before the row write throws the bytes away, and after a failed row write
// the blob sweeper removes them unless the row landed anyway.
func (o *Orchestrator) SubmitWithContent(ctx context.Context, artifact api.ArtifactInput, content blob.Upload) (api.Submission, error) {
	return o.SubmitWithPolicy(ctx, artifact, content, "")
}

// SubmitWithPolicy validates the artifact and optional policy ID, pins the
// resolved policy version on the submission, commits any uploaded content, and
// stores the accepted submission row (#66, #67, #68, #69).
func (o *Orchestrator) SubmitWithPolicy(ctx context.Context, artifact api.ArtifactInput, content blob.Upload, policyID string) (api.Submission, error) {
	if content != nil {
		// Discard does nothing after a successful Commit. So this one line
		// covers every early return below without leaking the staged bytes.
		defer content.Discard()
	}
	normArtifact, err := api.ValidateAndNormalizeArtifact(artifact, o.cfg.Gateway.MaxContentBytes)
	if err != nil {
		return api.Submission{}, err
	}
	pol, err := o.policies.Resolve(policyID)
	if err != nil {
		return api.Submission{}, err
	}
	polDef := pol.Definition()
	// The metadata and the bytes must come as a pair. A submission that says
	// "I have content" with no stored bytes would mislead every provider.
	if (normArtifact.ContentMeta != nil) != (content != nil) {
		return api.Submission{}, errors.New("content metadata and content bytes must be given together")
	}
	now := time.Now().UTC()
	sub := api.Submission{
		PolicySnapshot: &polDef,
		SchemaVersion:  api.SchemaVersionV1,
		ID:             api.NewID("submission"),
		AcceptedAt:     now,
		Artifact:       normArtifact,
		Policy: &api.PolicyReportRef{
			ID:      polDef.ID,
			Version: polDef.Version,
		},
	}
	if err := sub.TransitionTo(api.SubmissionAccepted, "", now); err != nil {
		return api.Submission{}, err
	}
	// Store the bytes BEFORE the submission row. A worker can claim the row
	// the moment it exists, and it must find the bytes already in place.
	if content != nil {
		if err := content.Commit(sub.ID); err != nil {
			return api.Submission{}, err
		}
	}
	// A failed row write keeps the bytes. PostgreSQL and SQLite can report
	// an error for a write that committed, and a worker may run that row.
	writeCtx, cancel := context.WithTimeout(ctx, rowWriteTimeout)
	defer cancel()
	if err := o.store.PutSubmission(writeCtx, sub); err != nil {
		return api.Submission{}, err
	}
	sub.PolicySnapshot = nil
	o.signalWake()
	return sub, nil
}
