---- MODULE Content ----
\* Copyright (c) 2026 Contributors to the Eclipse Foundation
\*
\* SPDX-License-Identifier: EPL-2.0

\* The life of one uploaded file: its staging file, its committed blob, and
\* the submission row that owns it. Three actors share them: the HTTP handler
\* that receives the upload (multipart.go, handlers.go, submit.go), one worker
\* that runs the submission (execution.go, outcome.go), and the blob sweeper
\* (blob_sweep.go).
\*
\* Every blob store call (internal/blob/file_store.go, file_upload.go) and
\* every Store call (PutSubmission, GetSubmission, ClaimNextSubmission) is one
\* atomic step. Time is not a clock: the blob is "older than orphanGrace" or
\* not, and the staging file is "older than staleUploadAge" or not.

EXTENDS Naturals

CONSTANTS
  MaxAttempts  \* Orchestrator.maxAttempts (DefaultMaxAttempts is 3)

\* What the real environment can do. TRUE in Content.cfg.
CONSTANTS
  \* PutSubmission can return an error although its INSERT or UPDATE
  \* committed: the context ends or the connection drops after the commit
  \* (pgx on PostgreSQL; on SQLite, stmt.exec in modernc.org/sqlite returns
  \* ctx.Err() when the context ends after the step finished).
  PutCanErrAfterCommit

\* Guards of the real code. Each is TRUE in Content.cfg. A mutant config
\* turns one off to show that a rule depends on it.
CONSTANTS
  CommitBeforePut,           \* submit.go:SubmitWithContent commits the blob before PutSubmission
  KeepsBytesAfterPutError,   \* submit.go:SubmitWithContent leaves the blob to the sweeper when PutSubmission fails
  CommitStartsGrace,         \* file_upload.go:Commit sets the blob's mtime to the commit time
  RowWriteEndsBeforeGrace,   \* submit.go:SubmitWithContent bounds PutSubmission by rowWriteTimeout, below orphanGrace
  DeleteAfterTerminalSave,   \* outcome.go: deleteContent runs only after the terminal save succeeded
  SweepWaitsForGrace,        \* blob_sweep.go:blobIsNeeded keeps a row-less blob younger than orphanGrace
  SweepKeepsOnLookupError,   \* blob_sweep.go:blobIsNeeded keeps the blob when GetSubmission fails
  SweepKeepsActive,          \* blob_sweep.go:blobIsNeeded keeps the blob of a non-terminal row
  SweepDeletesTerminal,      \* blob_sweep.go:blobIsNeeded drops the blob of a terminal row
  SweepDeletesOrphans,       \* blob_sweep.go:blobIsNeeded drops a row-less blob past orphanGrace
  SweepRemovesStaleUploads   \* blob_sweep.go:sweepBlobs calls RemoveStaleUploads

VARIABLES
  hpc,           \* where the upload request is
  staging,       \* the staging file staging/upload-*.part exists
  stagingStale,  \* it was last written more than staleUploadAge ago
  blob,          \* the blob <submission-id>.blob exists
  blobOld,       \* its mtime is more than orphanGrace ago
  row,           \* the submission row: "none", "accepted", "running" or "terminal"
  counted,       \* Attempts - Interruptions of the row (api.AttemptsExhausted)
  wpc,           \* where the worker is
  spc,           \* where the sweeper is
  openedMissing  \* a worker opened the content of an active row and found no blob

vars == <<hpc, staging, stagingStale, blob, blobOld, row, counted, wpc, spc, openedMissing>>

Active   == {"accepted", "running"}
\* "terminal" stands for completed, partial and failed: the sweeper and
\* deleteContent treat all three the same (api.SubmissionStatus.IsTerminal).
Rows     == {"none"} \cup Active \cup {"terminal"}

\* "accepted202": the client got 202. "rejected": the client got an error.
\* "crashed": the gateway process died; nothing of this request runs again.
HandlerEnd == {"accepted202", "rejected", "crashed"}

\* With CommitBeforePut the handler goes parsed -> committed -> accepted202.
\* Without it, parsed -> rowWritten -> accepted202.
beforeCommit == IF CommitBeforePut THEN "parsed" ELSE "rowWritten"
afterCommit  == IF CommitBeforePut THEN "committed" ELSE "accepted202"
beforePut    == IF CommitBeforePut THEN "committed" ELSE "parsed"
afterPut     == IF CommitBeforePut THEN "accepted202" ELSE "rowWritten"

\* The step that may run while the row write is in flight is the one after
\* the blob commit and before PutSubmission returns.
RowWritePending == CommitBeforePut /\ hpc = "committed"

\* With DeleteAfterTerminalSave the worker saves from "scanning" and then
\* deletes. Without it, it deletes first ("deletedEarly") and then saves.
saveFrom == IF DeleteAfterTerminalSave THEN "scanning" ELSE "deletedEarly"

TypeOK ==
  /\ hpc \in {"uploading", "parsed", "committed", "rowWritten", "putFailed"} \cup HandlerEnd
  /\ staging \in BOOLEAN /\ stagingStale \in BOOLEAN
  /\ blob \in BOOLEAN /\ blobOld \in BOOLEAN
  /\ row \in Rows
  /\ counted \in 0..MaxAttempts
  /\ wpc \in {"idle", "claimed", "scanning", "deletedEarly", "finishing"}
  /\ spc \in {"idle", "deleting"}
  /\ openedMissing \in BOOLEAN

\* multipart.go:parseMultipartSubmission has called NewUpload for the
\* "content" part, so the staging file exists and the body is streaming in.
Init ==
  /\ hpc = "uploading"
  /\ staging = TRUE /\ stagingStale = FALSE
  /\ blob = FALSE /\ blobOld = FALSE
  /\ row = "none" /\ counted = 0
  /\ wpc = "idle" /\ spc = "idle"
  /\ openedMissing = FALSE

----
\* The HTTP handler.

\* The body or the artifact is bad, or the client went away. The deferred
\* Discard in parseMultipartSubmission, or the one in SubmitWithContent
\* after ValidateAndNormalizeArtifact fails, removes the staging file.
RejectUpload ==
  /\ hpc \in {"uploading", "parsed"}
  /\ hpc' = "rejected"
  /\ staging' = FALSE
  /\ UNCHANGED <<stagingStale, blob, blobOld, row, counted, wpc, spc, openedMissing>>

\* NextPart returns io.EOF and SubmitWithContent has validated the artifact.
FinishUpload ==
  /\ hpc = "uploading"
  /\ hpc' = "parsed"
  /\ UNCHANGED <<staging, stagingStale, blob, blobOld, row, counted, wpc, spc, openedMissing>>

\* file_upload.go:Commit syncs the staging file, sets its mtime to now, and
\* renames it to the blob. Without the new mtime the blob may already be past
\* orphanGrace: the client may send other fields after the file part until
\* UploadReadTimeout, which is at least defaultOrphanGrace.
CommitUpload ==
  /\ hpc = beforeCommit
  /\ hpc' = afterCommit
  /\ staging' = FALSE
  /\ blob' = TRUE
  /\ blobOld' \in CASE ~SweepWaitsForGrace -> {TRUE}
                    [] CommitStartsGrace   -> {FALSE}
                    [] OTHER               -> BOOLEAN
  /\ UNCHANGED <<stagingStale, row, counted, wpc, spc, openedMissing>>

\* Sync, Close or Rename fails. Commit then calls os.Remove on the staging
\* file and ignores its error, so the file may stay.
CommitFails ==
  /\ hpc = beforeCommit
  /\ hpc' = "rejected"
  /\ staging' \in BOOLEAN
  /\ UNCHANGED <<stagingStale, blob, blobOld, row, counted, wpc, spc, openedMissing>>

\* submit.go:SubmitWithContent, PutSubmission (insertAccepted) succeeds.
PutLands ==
  /\ hpc = beforePut
  /\ hpc' = afterPut
  /\ row' = "accepted"
  /\ UNCHANGED <<staging, stagingStale, blob, blobOld, counted, wpc, spc, openedMissing>>

\* PutSubmission fails and the INSERT did not commit.
PutFails ==
  /\ hpc = beforePut
  /\ hpc' = "putFailed"
  /\ UNCHANGED <<staging, stagingStale, blob, blobOld, row, counted, wpc, spc, openedMissing>>

\* PutSubmission returns an error, but the INSERT committed.
PutLandsButErrs ==
  /\ PutCanErrAfterCommit
  /\ hpc = beforePut
  /\ hpc' = "putFailed"
  /\ row' = "accepted"
  /\ UNCHANGED <<staging, stagingStale, blob, blobOld, counted, wpc, spc, openedMissing>>

\* SubmitWithContent answers 500 after the PutSubmission error and leaves the
\* blob to the sweeper, because the row may have landed. Its deferred Discard
\* removes a staging file not yet committed.
AnswerPutError ==
  /\ hpc = "putFailed"
  /\ hpc' = "rejected"
  /\ blob' = (blob /\ KeepsBytesAfterPutError)
  /\ staging' = FALSE
  /\ UNCHANGED <<stagingStale, blobOld, row, counted, wpc, spc, openedMissing>>

\* The gateway process dies. A crash during the INSERT is either PutLands or
\* PutFails followed by this step, so it needs no step of its own.
Crash ==
  /\ hpc \in {"uploading", "parsed", "committed", "rowWritten"}
  /\ hpc' = "crashed"
  /\ UNCHANGED <<staging, stagingStale, blob, blobOld, row, counted, wpc, spc, openedMissing>>

----
\* The worker. One worker, so no two attempts overlap (see the leases model).

\* memory_store.go and sql_claim.go:ClaimNextSubmission on a row with tries left.
Claim ==
  /\ wpc = "idle"
  /\ row \in Active
  /\ counted < MaxAttempts
  /\ row' = "running"
  /\ counted' = counted + 1
  /\ wpc' = "claimed"
  /\ UNCHANGED <<hpc, staging, stagingStale, blob, blobOld, spc, openedMissing>>

\* ClaimNextSubmission marks a row with no tries left "failed" and runs
\* nothing. It does not touch the bytes.
ClaimExhausted ==
  /\ wpc = "idle"
  /\ row = "running"
  /\ counted >= MaxAttempts
  /\ row' = "terminal"
  /\ UNCHANGED <<hpc, staging, stagingStale, blob, blobOld, counted, wpc, spc, openedMissing>>

\* A provider adapter calls Artifact.OpenContent (content.go:OpenContent),
\* which returns blob.ErrNotFound when the blob is gone.
OpenContent ==
  /\ wpc = "claimed"
  /\ wpc' = "scanning"
  /\ openedMissing' = (openedMissing \/ ~blob)
  /\ UNCHANGED <<hpc, staging, stagingStale, blob, blobOld, row, counted, spc>>

\* Only without DeleteAfterTerminalSave: deleteContent before the save.
DeleteEarly ==
  /\ ~DeleteAfterTerminalSave
  /\ wpc = "scanning"
  /\ wpc' = "deletedEarly"
  /\ blob' = FALSE
  /\ UNCHANGED <<hpc, staging, stagingStale, blobOld, row, counted, spc, openedMissing>>

\* outcome.go:completeSubmission (saveWhileLeaseHeld) or failSubmission
\* saves a terminal status.
SaveTerminal ==
  /\ wpc = saveFrom
  /\ row' = "terminal"
  /\ wpc' = IF DeleteAfterTerminalSave THEN "finishing" ELSE "idle"
  /\ UNCHANGED <<hpc, staging, stagingStale, blob, blobOld, counted, spc, openedMissing>>

\* The terminal save fails. The row stays "running" and the bytes stay, so
\* the next claim runs it again or fails it.
SaveTerminalFails ==
  /\ wpc = saveFrom
  /\ wpc' = "idle"
  /\ UNCHANGED <<hpc, staging, stagingStale, blob, blobOld, row, counted, spc, openedMissing>>

\* The terminal save commits but returns an error, so deleteContent is skipped.
SaveTerminalLandsButErrs ==
  /\ PutCanErrAfterCommit
  /\ wpc = saveFrom
  /\ row' = "terminal"
  /\ wpc' = "idle"
  /\ UNCHANGED <<hpc, staging, stagingStale, blob, blobOld, counted, spc, openedMissing>>

\* content.go:deleteContent after the terminal save.
DeleteContent ==
  /\ wpc = "finishing"
  /\ wpc' = "idle"
  /\ blob' = FALSE
  /\ UNCHANGED <<hpc, staging, stagingStale, blobOld, row, counted, spc, openedMissing>>

DeleteContentFails ==
  /\ wpc = "finishing"
  /\ wpc' = "idle"
  /\ UNCHANGED <<hpc, staging, stagingStale, blob, blobOld, row, counted, spc, openedMissing>>

\* outcome.go:scheduleRetry, a lost lease, or a worker crash. The row stays
\* "running", the bytes stay, and the attempt counts.
HandBack ==
  /\ wpc = "scanning"
  /\ wpc' = "idle"
  /\ UNCHANGED <<hpc, staging, stagingStale, blob, blobOld, row, counted, spc, openedMissing>>

\* outcome.go:releaseForShutdown adds one to Interruptions, so the attempt
\* does not count. The bytes stay.
ReleaseForShutdown ==
  /\ wpc = "scanning"
  /\ wpc' = "idle"
  /\ counted' = counted - 1
  /\ UNCHANGED <<hpc, staging, stagingStale, blob, blobOld, row, spc, openedMissing>>

----
\* The sweeper (blob_sweep.go:sweepBlobs). List and the GetSubmission of one
\* entry are one step: a blob that List returned and that is gone by now
\* only leads to a Delete of a missing file, which file_store.go:Delete
\* treats as success.

\* blob_sweep.go:blobIsNeeded when GetSubmission succeeds.
BlobIsNeeded ==
  CASE row = "none"   -> ~(SweepDeletesOrphans /\ blobOld)
    [] row \in Active -> SweepKeepsActive
    [] OTHER          -> ~SweepDeletesTerminal

\* file_store.go:RemoveStaleUploads.
SweepStaleUploads ==
  /\ SweepRemovesStaleUploads
  /\ staging /\ stagingStale
  /\ staging' = FALSE
  /\ UNCHANGED <<hpc, stagingStale, blob, blobOld, row, counted, wpc, spc, openedMissing>>

\* GetSubmission answers and blobIsNeeded says the blob can go. When it says
\* keep, nothing changes.
SweepCheck ==
  /\ spc = "idle"
  /\ blob
  /\ ~BlobIsNeeded
  /\ spc' = "deleting"
  /\ UNCHANGED <<hpc, staging, stagingStale, blob, blobOld, row, counted, wpc, openedMissing>>

\* GetSubmission fails. The real code keeps the blob, which changes nothing.
SweepLookupFails ==
  /\ ~SweepKeepsOnLookupError
  /\ spc = "idle"
  /\ blob
  /\ spc' = "deleting"
  /\ UNCHANGED <<hpc, staging, stagingStale, blob, blobOld, row, counted, wpc, openedMissing>>

SweepDelete ==
  /\ spc = "deleting"
  /\ spc' = "idle"
  /\ blob' = FALSE
  /\ UNCHANGED <<hpc, staging, stagingStale, blobOld, row, counted, wpc, openedMissing>>

\* A failed Delete is logged and tried again on the next sweep.
SweepDeleteFails ==
  /\ spc = "deleting"
  /\ spc' = "idle"
  /\ UNCHANGED <<hpc, staging, stagingStale, blob, blobOld, row, counted, wpc, openedMissing>>

----
\* Time.

\* PutSubmission can wait for a pooled connection or a SQLite lock. Only its
\* deadline keeps the blob from reaching orphanGrace while the write is in
\* flight.
GraceElapses ==
  /\ blob /\ ~blobOld
  /\ ~(RowWritePending /\ RowWriteEndsBeforeGrace)
  /\ blobOld' = TRUE
  /\ UNCHANGED <<hpc, staging, stagingStale, blob, row, counted, wpc, spc, openedMissing>>

\* staleUploadAge is 3 x UploadReadTimeout, so only a staging file that no
\* request writes any more can get that old.
StagingGoesStale ==
  /\ staging /\ ~stagingStale
  /\ hpc \in HandlerEnd
  /\ stagingStale' = TRUE
  /\ UNCHANGED <<hpc, staging, blob, blobOld, row, counted, wpc, spc, openedMissing>>

\* Nothing is left to happen to this upload. Leftover bytes may remain, which
\* NoLeftover reports.
Done ==
  /\ hpc \in HandlerEnd
  /\ wpc = "idle" /\ spc = "idle"
  /\ row \notin Active
  /\ UNCHANGED vars

Next ==
  \/ RejectUpload \/ FinishUpload \/ CommitUpload \/ CommitFails
  \/ PutLands \/ PutFails \/ PutLandsButErrs
  \/ AnswerPutError \/ Crash
  \/ Claim \/ ClaimExhausted \/ OpenContent \/ DeleteEarly
  \/ SaveTerminal \/ SaveTerminalFails \/ SaveTerminalLandsButErrs
  \/ DeleteContent \/ DeleteContentFails \/ HandBack \/ ReleaseForShutdown
  \/ SweepStaleUploads \/ SweepCheck \/ SweepLookupFails
  \/ SweepDelete \/ SweepDeleteFails
  \/ GraceElapses \/ StagingGoesStale
  \/ Done

\* The sweeper runs every sweepInterval and a failing Delete does not fail
\* forever. Time passes.
Fairness ==
  /\ WF_vars(GraceElapses) /\ WF_vars(StagingGoesStale)
  /\ WF_vars(SweepStaleUploads) /\ WF_vars(SweepCheck)
  /\ SF_vars(SweepDelete)

Spec == Init /\ [][Next]_vars /\ Fairness

----
\* Rules.

\* Rule 1. When a worker opens the content of a submission that can still
\* run, the bytes are there. Harm: the provider gets blob.ErrNotFound, the
\* submission ends "failed" (or retries until it does), and the client that
\* got 202 never gets a scan of its file.
OpenFindsBytes == ~openedMissing

\* Rule 2. Once the request is over and its row is terminal or was never
\* written, the blob and the staging file are eventually gone. Harm: disk
\* fills with files nobody will read, and uploaded artifacts stay on disk
\* after their scan.
Settled   == hpc \in HandlerEnd /\ row \notin Active
NoLeftover == Settled ~> (~blob /\ ~staging)

====
