# Eclipse SCINTX Architecture — Initial Gateway

This document describes the initial containerized Eclipse SCINTX gateway: its parts, and how a submission moves through them. [PHILOSOPHY.md](PHILOSOPHY.md) explains why it is built this way.

---

## 1. Components

- **HTTP API (`internal/server/`).** A client submits one artifact and polls for its result. An artifact is named in exactly one way: by Package URL, by digest, or as uploaded bytes. Invalid input is refused at the boundary.
- **Gateway (`internal/gateway/`).** Stores each submission and runs a pool of workers that claim submissions and scan them with the provider adapters.
- **Storage.** Submissions live in a database (SQLite or PostgreSQL), so they survive restarts. Uploaded bytes live in a separate blob store (`internal/blob/`).
- **Provider adapters (`adapter/`).** Each adapter asks one vulnerability provider about an artifact and turns its answer into a report.
- **Policy evaluation (`internal/policy/`).** Loads YAML policies (`policies/`) at startup and evaluates each finished submission's aggregated provider reports to produce a `PolicyReport` (`satisfied`, `violated`, or `undetermined`) with the triggered rules and evidence.
- **Configuration (`internal/config/`).** Settings and secrets are loaded once at startup.
- **Health probes.** Liveness and readiness endpoints, and a `scintx health` command for the container health check.

---

## 2. Submission Lifecycle

A submission is accepted, scanned, and ends with a verdict: completed, partial, or failed. Workers claim submissions with a lease instead of running them in the background, so a crash or a deploy never loses one: when a lease runs out, another worker picks the submission up. Each submission has a limited number of tries, so none can be stuck forever, and a deploy does not use one up.

```mermaid
stateDiagram-v2
  s0: Accepted, waiting for a worker
  s1: Scanning
  s2: Recording a failure
  s3: Waiting before it can run again
  s4: Handing back after a deploy
  s5: Scheduling a retry
  s6: Saving the result
  s7: Completed
  s8: Ready to run again
  s9: Failed
  s10: Partial
  [*] --> s0
  s0 --> s1: a worker claims it
  s1 --> s2: the scan fails
  s1 --> s3: the worker loses its lease
  s1 --> s4: a deploy cuts the scan short
  s1 --> s5: a provider asks to try again
  s1 --> s6: the scan finishes
  s2 --> s3: the failure save hits a database error
  s2 --> s9: the failure is saved
  s3 --> s8: the lease or retry delay runs out
  s5 --> s3: the retry delay is set
  s6 --> s7: every provider reported, saved
  s6 --> s10: some providers reported, saved
  s2 --> s8: the failure save hits a database error
  s4 --> s8: the lease is handed back
  s4 --> s3: the lease is handed back
  s5 --> s8: the retry delay is set
  s8 --> s1: a worker claims it
  s8 --> s9: a worker finds no try left
```

---

## 3. Uploaded Content

Uploaded bytes are streamed to disk, never held in memory, and stored apart from the database. A submission owns its bytes: they are kept while it can still run and deleted once it finishes. A background sweeper removes anything that a crash or a failed request leaves behind.

```mermaid
stateDiagram-v2
  s0: Upload streaming to a staging file
  s1: Staging file left, fresh
  s2: Nothing stored, request failed
  s3: Bytes stored, row write in flight
  s4: Staging file left, stale
  s5: Accepted, waiting for a worker
  s6: Bytes with no row, within the grace
  s7: Row written, client about to get 500
  s8: Row write failed, client gets 500 next
  s9: Running, provider reads the bytes
  s10: Bytes with no row, past the grace
  s11: Waiting to run again
  s12: Finished, bytes still on disk
  s13: Finished, bytes deleted
  [*] --> s0
  s0 --> s1: the gateway crashes or the commit fails
  s0 --> s2: the request is rejected or the client leaves
  s1 --> s4: the staging file goes stale
  s0 --> s3: the upload is committed as the blob
  s3 --> s5: the row is written, the client gets 202
  s3 --> s6: the gateway crashes
  s3 --> s7: the row is written but the write reports an error
  s3 --> s8: the row write fails
  s4 --> s2: the sweeper removes the stale staging file
  s5 --> s9: a worker claims the submission
  s6 --> s10: the grace period passes
  s7 --> s9: a worker claims the submission
  s7 --> s5: the client gets 500
  s8 --> s6: the client gets 500
  s8 --> s10: the client gets 500
  s8 --> s2: the client gets 500
  s9 --> s11: retry, lost lease, crash, shutdown, or the final save fails
  s9 --> s12: the final status is saved
  s10 --> s2: the sweeper deletes the bytes
  s11 --> s9: a worker claims the submission
  s11 --> s12: a claim finds no tries left and fails it
  s12 --> s13: the worker or the sweeper deletes the bytes
```

---

## 4. Provider Adapters

The gateway runs every adapter that supports the artifact at the same time and keeps one report per provider. When some providers fail, the submission ends as partial and keeps the good reports.

Logic that comes from a specification, such as Package URL or CVSS, is written once in shared packages. What one provider needs in order to conform to it lives in that adapter's conformance layer. When a provider cannot be adapted safely, the adapter fails closed and says why. See [CONFORMANCE.md](CONFORMANCE.md).

---

## 5. Aggregation and Policy Decision

The gateway stores a private snapshot of the validated policy with queued work. The snapshot controls provider selection, the deadline and evaluation even if the catalog changes or a worker exhausts the attempt limit. HTTP clients receive only the policy reference and results. For older rows without a snapshot, the worker requires a matching ID and version. If the rules are unavailable, evaluation fails with an undetermined verdict and unavailable evidence. For those legacy rows only, the required aggregate capability and deadline fields retain gateway defaults and do not describe an executed policy.

When a submission reaches a terminal state (`completed`, `partial`, or `failed`), the gateway records the completion `reason`, builds an immutable `AggregateReport` (`GET /v1/submissions/{id}/aggregate-report`) capturing provider selection, execution runs, and normalized reports, and evaluates the submission's pinned YAML policy to produce a `PolicyReport` (`GET /v1/submissions/{id}/policy-report`) with `verdict`, `evidenceStatus`, and the matched rules and evidence.
