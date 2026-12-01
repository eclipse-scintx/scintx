---- MODULE Leases ----
\* Copyright (c) 2026 Contributors to the Eclipse Foundation
\*
\* SPDX-License-Identifier: EPL-2.0

\* One submission row and the gateway workers that compete for it.
\*
\* The row is what the Store keeps (internal/gateway/store.go): status,
\* attempts (also the fencing token), interruptions, and the lease. Each
\* worker runs ExecuteClaimedSubmission (execution.go). Every store call is
\* one atomic step, as it is one mutex section in MemoryStore and one
\* statement or transaction in SQLStore. The claim is two steps, the SELECT
\* and the UPDATE of claimOneCandidate (sql_claim.go), as if the row lock
\* were missing, so the UPDATE's own recheck is what the model relies on.
\*
\* Time is not modeled as a clock. The lease is "live" or not, and each
\* worker knows whether its local deadline (heartbeat.go) has passed.

EXTENDS Integers, FiniteSets

CONSTANTS
  Workers,      \* the worker goroutines, across all gateways
  MaxAttempts,  \* Orchestrator.maxAttempts (DefaultMaxAttempts is 3)
  MaxDbErrors,  \* how many store calls may fail with a brief error in one run
  MaxDeploys,   \* how many graceful shutdowns may cut a scan short
  SaveRoom      \* how many save tries fit into the lease that is left
                \* when a scan ends. The heartbeat renews every third of
                \* the lease and saveWhileLeaseHeld retries at that pace,
                \* so two tries fit unless a renewal just failed.

\* Guards of the real code. Each is TRUE in Leases.cfg. A mutant config
\* turns one off to show that a rule depends on it.
CONSTANTS
  Fenced,             \* writes check attempts (PutSubmission, updateLease, the lease UPDATEs)
  ChecksTransition,   \* PutSubmission checks api.CanTransition against the stored status
  ClaimRechecks,      \* the claim UPDATE rechecks attempts, status and lease
  CapChecked,         \* the claim fails a row whose tries are used up (AttemptsExhausted)
  LocalDeadlineFirst, \* the local deadline never comes after the stored lease
  SaveRetries         \* saveWhileLeaseHeld retries a failed save while the lease holds

VARIABLES
  status, attempts, interruptions, lease,  \* the stored row
  pc, seen, att, local, goal, saveTries,   \* per worker
  dbErrors, deploys,                       \* the environment's budget
  verdict, staleWrite, gaveUpSave          \* history, for the rules

row     == <<status, attempts, interruptions, lease>>
worker  == <<pc, seen, att, local, goal, saveTries>>
history == <<verdict, staleWrite, gaveUpSave>>
vars    == <<row, worker, dbErrors, deploys, history>>

Statuses == {"accepted", "running", "completed", "partial", "failed"}
Active   == {"accepted", "running"}
Terminal == {"completed", "partial", "failed"}

\* api.submissionTransitions (api/submission.go).
CanTransition(from, to) ==
  CASE from = "accepted" -> to \in {"running", "failed"}
    [] from = "running"  -> to \in {"running", "completed", "partial", "failed"}
    [] OTHER             -> FALSE

\* "scanning": the hook or adapters run and the heartbeat renews.
\* "saving":   completeSubmission, inside saveWhileLeaseHeld.
\* "failing":  failSubmission. "retrying": scheduleRetry.
\* "releasing", "releasingLease": the two writes of releaseForShutdown.
Holding == {"scanning", "saving"}
Pcs == {"idle", "found"} \cup Holding \cup {"failing", "retrying", "releasing", "releasingLease"}

TypeOK ==
  /\ status \in Statuses
  /\ attempts \in 0..(MaxAttempts + MaxDeploys + 1)
  /\ interruptions \in 0..MaxDeploys
  /\ lease \in {"none", "live", "expired"}
  /\ pc \in [Workers -> Pcs]
  /\ local \in [Workers -> BOOLEAN]
  /\ goal \in [Workers -> {"none", "completed", "partial"}]
  /\ dbErrors \in 0..MaxDbErrors
  /\ deploys \in 0..MaxDeploys

Init ==
  /\ status = "accepted"
  /\ attempts = 0
  /\ interruptions = 0
  /\ lease = "none"
  /\ pc = [w \in Workers |-> "idle"]
  /\ seen = [w \in Workers |-> 0]
  /\ att = [w \in Workers |-> 0]
  /\ local = [w \in Workers |-> FALSE]
  /\ goal = [w \in Workers |-> "none"]
  /\ saveTries = [w \in Workers |-> 0]
  /\ dbErrors = 0
  /\ deploys = 0
  /\ verdict = "none"
  /\ staleWrite = FALSE
  /\ gaveUpSave = FALSE

\* A store call fails with a brief error and changes nothing in the row.
DbErrorLeft == dbErrors < MaxDbErrors
UseDbError == dbErrors' = dbErrors + 1

\* Whether a PutSubmission of next by worker w lands.
PutLands(w, next) ==
  /\ Fenced => attempts = att[w]
  /\ ChecksTransition => CanTransition(status, next)

\* Whether a fenced lease call by worker w lands (updateLease, execLeaseUpdate).
LeaseCallLands(w) == Fenced => (status = "running" /\ attempts = att[w])

\* A write that landed although a newer attempt owns the row.
NoteStale(w) == staleWrite' = (staleWrite \/ attempts # att[w])

FirstVerdict(s) == verdict' = IF verdict = "none" THEN s ELSE verdict

Stop(w) ==
  /\ pc' = [pc EXCEPT ![w] = "idle"]
  /\ local' = [local EXCEPT ![w] = FALSE]

\* ClaimNextSubmission, the SELECT: the best row that is active with no
\* live lease (findClaimableSQLite, the s.pending scan in MemoryStore).
FindClaimable(w) ==
  /\ pc[w] = "idle"
  /\ status \in Active
  /\ lease # "live"
  /\ pc' = [pc EXCEPT ![w] = "found"]
  /\ seen' = [seen EXCEPT ![w] = attempts]
  /\ UNCHANGED <<row, att, local, goal, saveTries, dbErrors, deploys, history>>

\* ClaimNextSubmission, the UPDATE. It works on the payload the SELECT read,
\* so attempts become seen + 1. A row out of tries becomes "failed".
ClaimUpdate(w) ==
  /\ pc[w] = "found"
  /\ IF ClaimRechecks /\ ~(attempts = seen[w] /\ status \in Active /\ lease # "live")
     THEN \* candidateSkipped: another worker changed the row first.
          /\ pc' = [pc EXCEPT ![w] = "idle"]
          /\ UNCHANGED <<row, seen, att, local, goal, saveTries, history>>
     ELSE IF CapChecked /\ seen[w] - interruptions >= MaxAttempts
     THEN /\ status' = "failed"
          /\ lease' = "none"
          /\ FirstVerdict("failed")
          /\ pc' = [pc EXCEPT ![w] = "idle"]
          /\ UNCHANGED <<attempts, interruptions, seen, att, local, goal, saveTries, staleWrite, gaveUpSave>>
     ELSE /\ status' = "running"
          /\ attempts' = seen[w] + 1
          /\ lease' = "live"
          /\ pc' = [pc EXCEPT ![w] = "scanning"]
          /\ att' = [att EXCEPT ![w] = seen[w] + 1]
          /\ local' = [local EXCEPT ![w] = TRUE]
          /\ saveTries' = [saveTries EXCEPT ![w] = 0]
          /\ UNCHANGED <<interruptions, seen, goal, history>>
  /\ UNCHANGED <<dbErrors, deploys>>

\* One heartbeat tick: RenewLease. A fenced answer means the lease is lost.
Renew(w) ==
  /\ pc[w] = "scanning"
  /\ local[w]
  /\ \/ /\ DbErrorLeft
        /\ UseDbError
        /\ UNCHANGED <<row, worker, deploys, history>>
     \/ /\ LeaseCallLands(w)
        /\ lease' = "live"
        /\ NoteStale(w)
        /\ UNCHANGED <<status, attempts, interruptions, worker, dbErrors, deploys, verdict, gaveUpSave>>
     \/ /\ ~LeaseCallLands(w)
        /\ Stop(w)
        /\ UNCHANGED <<row, seen, att, goal, saveTries, dbErrors, deploys, history>>

\* The local deadline passes during the scan: leaseDeadlineReached. The
\* heartbeat cancels the scan and the outcome is outcomeLeaseLost, which
\* writes nothing.
LocalDeadlinePasses(w) ==
  /\ pc[w] = "scanning"
  /\ local[w]
  /\ Stop(w)
  /\ UNCHANGED <<row, seen, att, goal, saveTries, dbErrors, deploys, history>>

\* The stored lease runs out. While a worker still holds its local deadline,
\* the stored lease cannot run out first (localLeaseDeadline).
LeaseRunsOut ==
  /\ lease = "live"
  /\ LocalDeadlineFirst => ~\E w \in Workers : pc[w] \in Holding /\ local[w]
  /\ lease' = "expired"
  /\ UNCHANGED <<status, attempts, interruptions, worker, dbErrors, deploys, history>>

\* The scan ends, and decideOutcome picks the outcome (attempt_outcome.go).
\* Exhausted is AttemptsExhausted on the worker's copy.
WorkerExhausted(w) == att[w] - interruptions >= MaxAttempts

ScanEnds(w) ==
  /\ pc[w] = "scanning"
  /\ local[w]
  /\ \/ /\ pc' = [pc EXCEPT ![w] = "saving"]           \* outcomeCompleted
        /\ goal' = [goal EXCEPT ![w] = "completed"]
     \/ /\ pc' = [pc EXCEPT ![w] = "saving"]           \* outcomePartial
        /\ goal' = [goal EXCEPT ![w] = "partial"]
     \/ /\ ~WorkerExhausted(w)                          \* outcomeRetry
        /\ pc' = [pc EXCEPT ![w] = "retrying"]
        /\ UNCHANGED goal
     \/ /\ pc' = [pc EXCEPT ![w] = "failing"]          \* outcomeFailed, outcomeTimedOut
        /\ UNCHANGED goal
  /\ UNCHANGED <<row, seen, att, local, saveTries, dbErrors, deploys, history>>

\* A graceful shutdown cuts the scan short: outcomeShutdown.
DeployCutsScan(w) ==
  /\ pc[w] = "scanning"
  /\ local[w]
  /\ deploys < MaxDeploys
  /\ deploys' = deploys + 1
  /\ pc' = [pc EXCEPT ![w] = "releasing"]
  /\ UNCHANGED <<row, seen, att, local, goal, saveTries, dbErrors, history>>

\* completeSubmission through saveWhileLeaseHeld. Each try is one
\* PutSubmission. After the last try that fits into the lease, the worker
\* gives up and the row stays "running".
Room == IF SaveRetries THEN SaveRoom ELSE 1

SaveTry(w) ==
  /\ pc[w] = "saving"
  /\ \/ /\ DbErrorLeft
        /\ UseDbError
        /\ IF saveTries[w] + 1 >= Room
           THEN /\ Stop(w)
                /\ gaveUpSave' = TRUE
                /\ UNCHANGED saveTries
           ELSE /\ saveTries' = [saveTries EXCEPT ![w] = saveTries[w] + 1]
                /\ UNCHANGED <<pc, local, gaveUpSave>>
        /\ UNCHANGED <<row, seen, att, goal, deploys, verdict, staleWrite>>
     \/ /\ PutLands(w, goal[w])
        /\ status' = goal[w]
        /\ lease' = "none"
        /\ FirstVerdict(goal[w])
        /\ NoteStale(w)
        /\ Stop(w)
        /\ UNCHANGED <<attempts, interruptions, seen, att, goal, saveTries, dbErrors, deploys, gaveUpSave>>
     \/ /\ ~PutLands(w, goal[w])                        \* ErrStaleAttempt: discard
        /\ Stop(w)
        /\ UNCHANGED <<row, seen, att, goal, saveTries, dbErrors, deploys, history>>

\* failSubmission: one PutSubmission of "failed". On a brief error the row
\* stays "running" and the next claim decides.
FailWrite(w) ==
  /\ pc[w] = "failing"
  /\ \/ /\ DbErrorLeft
        /\ UseDbError
        /\ UNCHANGED <<row, history>>
     \/ /\ PutLands(w, "failed")
        /\ status' = "failed"
        /\ lease' = "none"
        /\ FirstVerdict("failed")
        /\ NoteStale(w)
        /\ UNCHANGED <<attempts, interruptions, dbErrors, gaveUpSave>>
     \/ /\ ~PutLands(w, "failed")
        /\ UNCHANGED <<row, dbErrors, history>>
  /\ Stop(w)
  /\ UNCHANGED <<seen, att, goal, saveTries, deploys>>

\* scheduleRetry: DelayRetry sets the lease to the backoff. On any error
\* the current lease simply runs out.
RetryWrite(w) ==
  /\ pc[w] = "retrying"
  /\ \/ /\ DbErrorLeft
        /\ UseDbError
        /\ UNCHANGED <<row, history>>
     \/ /\ LeaseCallLands(w)
        /\ lease' = "live"
        /\ NoteStale(w)
        /\ UNCHANGED <<status, attempts, interruptions, dbErrors, verdict, gaveUpSave>>
     \/ /\ ~LeaseCallLands(w)
        /\ UNCHANGED <<row, dbErrors, history>>
  /\ Stop(w)
  /\ UNCHANGED <<seen, att, goal, saveTries, deploys>>

\* releaseForShutdown, first write: PutSubmission with Interruptions + 1.
\* If it fails, this attempt counts toward the cap.
ReleaseInterruption(w) ==
  /\ pc[w] = "releasing"
  /\ \/ /\ DbErrorLeft
        /\ UseDbError
        /\ pc' = [pc EXCEPT ![w] = "releasingLease"]
        /\ UNCHANGED <<row, history>>
     \/ /\ PutLands(w, "running")
        /\ status' = "running"
        /\ interruptions' = interruptions + 1
        /\ NoteStale(w)
        /\ pc' = [pc EXCEPT ![w] = "releasingLease"]
        /\ UNCHANGED <<attempts, lease, dbErrors, verdict, gaveUpSave>>
     \/ /\ ~PutLands(w, "running")                      \* a newer attempt owns it
        /\ pc' = [pc EXCEPT ![w] = "idle"]
        /\ UNCHANGED <<row, dbErrors, history>>
  /\ UNCHANGED <<seen, att, local, goal, saveTries, deploys>>

\* releaseForShutdown, second write: ReleaseLease. If it fails, the lease
\* runs out by itself.
ReleaseLease(w) ==
  /\ pc[w] = "releasingLease"
  /\ \/ /\ DbErrorLeft
        /\ UseDbError
        /\ UNCHANGED <<row, history>>
     \/ /\ LeaseCallLands(w)
        /\ lease' = "none"
        /\ NoteStale(w)
        /\ UNCHANGED <<status, attempts, interruptions, dbErrors, verdict, gaveUpSave>>
     \/ /\ ~LeaseCallLands(w)
        /\ UNCHANGED <<row, dbErrors, history>>
  /\ Stop(w)
  /\ UNCHANGED <<seen, att, goal, saveTries, deploys>>

\* The submission has its verdict and every worker is idle.
Done ==
  /\ status \in Terminal
  /\ \A w \in Workers : pc[w] = "idle"
  /\ UNCHANGED vars

Next ==
  \/ \E w \in Workers :
       \/ FindClaimable(w)
       \/ ClaimUpdate(w)
       \/ Renew(w)
       \/ LocalDeadlinePasses(w)
       \/ ScanEnds(w)
       \/ DeployCutsScan(w)
       \/ SaveTry(w)
       \/ FailWrite(w)
       \/ RetryWrite(w)
       \/ ReleaseInterruption(w)
       \/ ReleaseLease(w)
  \/ LeaseRunsOut
  \/ Done

Spec == Init /\ [][Next]_vars

\* At most one worker runs a scan of the submission while it believes it
\* holds the lease. Two would call the providers twice and race to write.
OneScanAtATime ==
  Cardinality({w \in Workers : pc[w] \in Holding /\ local[w]}) <= 1

\* A write from an attempt that a newer attempt replaced never lands.
\* Otherwise a worker that lost its lease could overwrite the newer result.
NoStaleWrite == ~staleWrite

\* Once the submission has a verdict, the verdict never changes.
\* A client that read "completed" must not later read "failed".
VerdictIsFinal == verdict # "none" => status = verdict

\* A submission runs at most MaxAttempts counted tries. Tries that a
\* graceful shutdown cut short do not count (AttemptsExhausted).
AttemptCapHolds == attempts - interruptions <= MaxAttempts

\* A finished scan is saved by the worker that ran it, despite up to
\* MaxDbErrors brief database errors. Otherwise the next claim reruns the
\* scan or, with no try left, marks the submission "failed".
BriefSaveErrorKeepsTheResult == ~gaveUpSave

====
