\* Copyright (c) 2026 Contributors to the Eclipse Foundation
\*
\* SPDX-License-Identifier: EPL-2.0

---------------------------- MODULE Pool ----------------------------
\* The gateway worker pool: how workers sleep, wake, claim, and stop.
\* Code: internal/gateway/worker.go, orchestrator.go, submit.go, and the
\* attempt outcomes of execution.go and outcome.go.
\*
\* A submission row is abstracted to one status. The store's claim is one
\* atomic step (ClaimNextSubmission runs in one transaction or under one
\* mutex). An attempt is one step from claim to final write, because no
\* other worker can claim the row while its lease holds.
EXTENDS Naturals

CONSTANTS
    W,                  \* number of workers (cfg.Gateway.Workers)
    N,                  \* number of row slots the model tracks
    WakeCap,            \* capacity of wakeCh: make(chan struct{}, workers)
    \* Guards of the real code. Pool.cfg sets each one TRUE. A mutant sets one FALSE.
    StopCheckGuard,     \* worker.go claimAndExecuteOne: select on o.stopCh first
    CascadeWake,        \* worker.go claimAndExecuteOne: o.signalWake() after a claim
    SubmitWake,         \* submit.go SubmitWithContent: o.signalWake() after PutSubmission
    PollWake,           \* worker.go pollLoop: o.signalWake() on ticker.C
    PollStopCase,       \* worker.go pollLoop: case <-o.stopCh
    WorkerStopCase,     \* worker.go workerLoop: case <-o.stopCh
    WaitAfterDeadline   \* orchestrator.go ShutdownWithContext: <-done after ctx.Done

Workers == 1..W
Rows == 1..N
NoRow == 0

\* Row states, in the store's terms.
\*   empty:   no live row in this slot: none yet, or it reached a terminal
\*            state (completed, partial, failed). A new row can take the slot.
\*   queued:  claimable now. Accepted, or running with lease_until passed.
\*   running: leased to a worker of this gateway that runs the attempt.
\*   leased:  lease_until is in the future and no worker runs the attempt:
\*            scheduleRetry's DelayRetry backoff, a lease the heartbeat lost,
\*            a final write that failed, or a gateway that crashed.
Statuses == {"empty", "queued", "running", "leased"}

\* Worker program counter, one value per atomic step of workerLoop.
\*   stopcheck: claimAndExecuteOne's select on o.stopCh
\*   ctxcheck:  claimAndExecuteOne's ctx.Err() check
\*   claim:     o.store.ClaimNextSubmission
\*   cascade:   o.signalWake() after a successful claim
\*   exec:      o.ExecuteClaimedSubmission, through its final write
\*   select:    workerLoop's select on stopCh, workerCtx.Done(), wakeCh
\*   exited:    workerLoop returned and ran o.wg.Done()
WorkerSteps == {"stopcheck", "ctxcheck", "claim", "cascade", "exec", "select", "exited"}

\* ShutdownWithContext phase.
\*   serving:  not called yet.
\*   waiting:  stopCh closed, waiting on wg.
\*   draining: ctx expired, cancelWorker ran, still waiting on wg.
\*   returned: ShutdownWithContext returned.
ShutdownPhases == {"serving", "waiting", "draining", "returned"}

VARIABLES
    status,        \* row state of each slot
    pc,            \* step of each worker goroutine
    runs,          \* the row each worker is executing, or NoRow
    sawStop,       \* the worker's last stopCh check found stopCh closed
    wake,          \* number of signals buffered in wakeCh
    started,       \* newOrchestrator ran its final o.signalWake()
    signalPending, \* Submit stored the row and has not called signalWake yet
    announced,     \* ghost: the code has promised a wake for this queued row
    poll,          \* pollLoop goroutine: "ticking" or "exited"
    sweeper,       \* sweepLoop goroutine: "running" or "exited"
    sh             \* ShutdownWithContext phase

vars == <<status, pc, runs, sawStop, wake, started, signalPending, announced, poll, sweeper, sh>>

stopClosed == sh # "serving"
\* workerCtx is canceled only by ShutdownWithContext, before it returns or on its deadline.
workerCtxDone == sh \in {"draining", "returned"}
\* o.wg counts every worker, pollLoop, and sweepLoop.
wgDone == (\A w \in Workers : pc[w] = "exited") /\ poll = "exited" /\ sweeper = "exited"

\* signalWake: a non-blocking send on wakeCh.
SendWake == wake' = IF wake < WakeCap THEN wake + 1 ELSE wake

TypeOK ==
    /\ status \in [Rows -> Statuses]
    /\ pc \in [Workers -> WorkerSteps]
    /\ runs \in [Workers -> Rows \cup {NoRow}]
    /\ sawStop \in [Workers -> BOOLEAN]
    /\ wake \in 0..WakeCap
    /\ started \in BOOLEAN
    /\ signalPending \in [Rows -> BOOLEAN]
    /\ announced \in [Rows -> BOOLEAN]
    /\ poll \in {"ticking", "exited"}
    /\ sweeper \in {"running", "exited"}
    /\ sh \in ShutdownPhases

\* newOrchestrator starts the workers first, so each starts in its claim
\* loop. Rows left by an earlier run enter through OtherGatewayStores, which
\* can be the first step.
Init ==
    /\ status = [r \in Rows |-> "empty"]
    /\ pc = [w \in Workers |-> "stopcheck"]
    /\ runs = [w \in Workers |-> NoRow]
    /\ sawStop = [w \in Workers |-> FALSE]
    /\ wake = 0
    /\ started = FALSE
    /\ signalPending = [r \in Rows |-> FALSE]
    /\ announced = [r \in Rows |-> FALSE]
    /\ poll = "ticking"
    /\ sweeper = "running"
    /\ sh = "serving"

-----------------------------------------------------------------------------
\* orchestrator.go newOrchestrator: o.signalWake() after starting the goroutines.
StartupWake ==
    /\ ~started
    /\ started' = TRUE
    /\ SendWake
    /\ UNCHANGED <<status, pc, runs, sawStop, signalPending, announced, poll, sweeper, sh>>

\* worker.go claimAndExecuteOne: select { case <-o.stopCh: return false; default: }
StopCheck(w) ==
    /\ pc[w] = "stopcheck"
    /\ sawStop' = [sawStop EXCEPT ![w] = stopClosed]
    /\ pc' = [pc EXCEPT ![w] = IF StopCheckGuard /\ stopClosed THEN "select" ELSE "ctxcheck"]
    /\ UNCHANGED <<status, runs, wake, started, signalPending, announced, poll, sweeper, sh>>

\* worker.go claimAndExecuteOne: if ctx.Err() != nil { return false }
CtxCheck(w) ==
    /\ pc[w] = "ctxcheck"
    /\ pc' = [pc EXCEPT ![w] = IF workerCtxDone THEN "select" ELSE "claim"]
    /\ UNCHANGED <<status, runs, sawStop, wake, started, signalPending, announced, poll, sweeper, sh>>

\* worker.go claimAndExecuteOne: ClaimNextSubmission leases claimable row r.
\* Which row depends on attempts and AcceptedAt, so the model allows any.
\* The cascade wake that follows covers every row still queued.
ClaimsRow(w, r) ==
    /\ pc[w] = "claim"
    /\ status[r] = "queued"
    /\ status' = [status EXCEPT ![r] = "running"]
    /\ runs' = [runs EXCEPT ![w] = r]
    /\ pc' = [pc EXCEPT ![w] = "cascade"]
    /\ announced' = [q \in Rows |-> IF q = r THEN FALSE ELSE announced[q] \/ status[q] = "queued"]
    /\ UNCHANGED <<sawStop, wake, started, signalPending, poll, sweeper, sh>>

\* worker.go claimAndExecuteOne: ClaimNextSubmission finds no claimable row
\* (ok is false), so the claim loop ends and the worker goes to sleep.
ClaimFindsNothing(w) ==
    /\ pc[w] = "claim"
    /\ \A r \in Rows : status[r] # "queued"
    /\ pc' = [pc EXCEPT ![w] = "select"]
    /\ UNCHANGED <<status, runs, sawStop, wake, started, signalPending, announced, poll, sweeper, sh>>

\* worker.go claimAndExecuteOne: ClaimNextSubmission returns an error
\* (database outage, or a canceled ctx in the SQL store). The worker logs it
\* and sleeps without a cascade, so no wake is owed for the rows left.
ClaimFails(w) ==
    /\ pc[w] = "claim"
    /\ pc' = [pc EXCEPT ![w] = "select"]
    /\ announced' = [r \in Rows |-> FALSE]
    /\ UNCHANGED <<status, runs, sawStop, wake, started, signalPending, poll, sweeper, sh>>

\* worker.go claimAndExecuteOne: o.signalWake() before ExecuteClaimedSubmission.
Cascade(w) ==
    /\ pc[w] = "cascade"
    /\ pc' = [pc EXCEPT ![w] = "exec"]
    /\ IF CascadeWake THEN SendWake ELSE UNCHANGED wake
    /\ UNCHANGED <<status, runs, sawStop, started, signalPending, announced, poll, sweeper, sh>>

\* execution.go ExecuteClaimedSubmission ends. decideOutcome reads
\* ctx.Err() once (shuttingDown). With workerCtx canceled and a hook error,
\* the outcome is outcomeShutdown: releaseForShutdown clears the lease, so
\* the row is queued at once. Otherwise:
\*   empty:  completeSubmission or failSubmission saved a terminal state.
\*   leased: outcomeRetry (scheduleRetry's DelayRetry; no wake is sent),
\*           outcomeLeaseLost, or a final write failed.
\* claimAndExecuteOne returns true, so `for o.claimAndExecuteOne(...) {}` claims again.
AttemptEnds(w) ==
    /\ pc[w] = "exec"
    /\ \E next \in IF workerCtxDone THEN {"empty", "queued", "leased"} ELSE {"empty", "leased"} :
         status' = [status EXCEPT ![runs[w]] = next]
    /\ runs' = [runs EXCEPT ![w] = NoRow]
    /\ pc' = [pc EXCEPT ![w] = "stopcheck"]
    /\ UNCHANGED <<sawStop, wake, started, signalPending, announced, poll, sweeper, sh>>

\* worker.go workerLoop: case <-o.wakeCh.
WorkerWakes(w) ==
    /\ pc[w] = "select"
    /\ wake > 0
    /\ wake' = wake - 1
    /\ pc' = [pc EXCEPT ![w] = "stopcheck"]
    /\ UNCHANGED <<status, runs, sawStop, started, signalPending, announced, poll, sweeper, sh>>

\* worker.go workerLoop: case <-o.stopCh or case <-o.workerCtx.Done(); then wg.Done().
WorkerExits(w) ==
    /\ pc[w] = "select"
    /\ (WorkerStopCase /\ stopClosed) \/ workerCtxDone
    /\ pc' = [pc EXCEPT ![w] = "exited"]
    /\ UNCHANGED <<status, runs, sawStop, wake, started, signalPending, announced, poll, sweeper, sh>>

\* worker.go pollLoop: case <-ticker.C: o.signalWake().
PollTicks ==
    /\ poll = "ticking"
    /\ IF PollWake THEN SendWake ELSE UNCHANGED wake
    /\ UNCHANGED <<status, pc, runs, sawStop, started, signalPending, announced, poll, sweeper, sh>>

\* worker.go pollLoop: case <-o.stopCh or case <-o.workerCtx.Done().
PollExits ==
    /\ poll = "ticking"
    /\ (PollStopCase /\ stopClosed) \/ workerCtxDone
    /\ poll' = "exited"
    /\ UNCHANGED <<status, pc, runs, sawStop, wake, started, signalPending, announced, sweeper, sh>>

\* blob_sweep.go sweepLoop: case <-o.stopCh, after the sweep in progress ends.
\* It has no workerCtx case. A sweep and its ticker touch no pool state, so
\* they are stuttering steps here.
SweeperExits ==
    /\ sweeper = "running"
    /\ stopClosed
    /\ sweeper' = "exited"
    /\ UNCHANGED <<status, pc, runs, sawStop, wake, started, signalPending, announced, poll, sh>>

\* submit.go SubmitWithContent: o.store.PutSubmission stores an accepted row.
SubmitStores(r) ==
    /\ status[r] = "empty"
    /\ ~signalPending[r]
    /\ status' = [status EXCEPT ![r] = "queued"]
    /\ signalPending' = [signalPending EXCEPT ![r] = TRUE]
    /\ announced' = [announced EXCEPT ![r] = TRUE]
    /\ UNCHANGED <<pc, runs, sawStop, wake, started, poll, sweeper, sh>>

\* submit.go SubmitWithContent: o.signalWake() after PutSubmission.
SubmitWakes(r) ==
    /\ signalPending[r]
    /\ signalPending' = [signalPending EXCEPT ![r] = FALSE]
    /\ IF SubmitWake THEN SendWake ELSE UNCHANGED wake
    /\ UNCHANGED <<status, pc, runs, sawStop, started, announced, poll, sweeper, sh>>

\* Another gateway on the same database accepts a row, or the row is left
\* from an earlier run. Nothing wakes this gateway.
OtherGatewayStores(r) ==
    /\ status[r] = "empty"
    /\ status' = [status EXCEPT ![r] = "queued"]
    /\ UNCHANGED <<pc, runs, sawStop, wake, started, signalPending, announced, poll, sweeper, sh>>

\* The store's clock passes lease_until: a retry backoff or a lease ran out.
\* No code runs and nothing wakes a worker.
LeaseRunsOut(r) ==
    /\ status[r] = "leased"
    /\ status' = [status EXCEPT ![r] = "queued"]
    /\ UNCHANGED <<pc, runs, sawStop, wake, started, signalPending, announced, poll, sweeper, sh>>

\* orchestrator.go ShutdownWithContext: o.stopOnce.Do(func() { close(o.stopCh) }).
ShutdownBegins ==
    /\ sh = "serving"
    /\ sh' = "waiting"
    /\ UNCHANGED <<status, pc, runs, sawStop, wake, started, signalPending, announced, poll, sweeper>>

\* ShutdownWithContext: case <-done: o.cancelWorker(), then return.
ShutdownSeesDone ==
    /\ sh = "waiting"
    /\ wgDone
    /\ sh' = "returned"
    /\ UNCHANGED <<status, pc, runs, sawStop, wake, started, signalPending, announced, poll, sweeper>>

\* ShutdownWithContext: case <-ctx.Done(): o.cancelWorker(), then <-done.
\* serve.go passes a 10 second timeout; Shutdown() passes a ctx that never ends.
DeadlinePasses ==
    /\ sh = "waiting"
    /\ sh' = IF WaitAfterDeadline THEN "draining" ELSE "returned"
    /\ UNCHANGED <<status, pc, runs, sawStop, wake, started, signalPending, announced, poll, sweeper>>

\* ShutdownWithContext: <-done returns after the deadline.
DrainEnds ==
    /\ sh = "draining"
    /\ wgDone
    /\ sh' = "returned"
    /\ UNCHANGED <<status, pc, runs, sawStop, wake, started, signalPending, announced, poll, sweeper>>

\* The pool has stopped. Lets TLC tell this end state from a deadlock.
Stopped ==
    /\ sh = "returned"
    /\ wgDone
    /\ UNCHANGED vars

WorkerStep(w) ==
    \/ StopCheck(w) \/ CtxCheck(w) \/ ClaimFails(w) \/ Cascade(w)
    \/ (\E r \in Rows : ClaimsRow(w, r)) \/ ClaimFindsNothing(w)
    \/ AttemptEnds(w) \/ WorkerWakes(w) \/ WorkerExits(w)

Next ==
    \/ StartupWake
    \/ \E w \in Workers : WorkerStep(w)
    \/ PollTicks \/ PollExits
    \/ SweeperExits
    \/ \E r \in Rows : SubmitStores(r) \/ SubmitWakes(r) \/ OtherGatewayStores(r) \/ LeaseRunsOut(r)
    \/ ShutdownBegins \/ ShutdownSeesDone \/ DeadlinePasses \/ DrainEnds
    \/ Stopped

\* Fairness only where something really makes the step happen:
\*   - A goroutine that can take a step takes it (WF): each worker,
\*     pollLoop's exit, sweepLoop's exit, ShutdownWithContext's return.
\*   - A ticker ticks (WF): PollTicks.
\*   - A select picks uniformly at random among ready cases (Go spec), so a
\*     case that is ready again and again is picked at last (SF). A worker
\*     that takes wakeCh leaves the select, so WorkerExits needs SF.
\*     pollLoop stays in its select, so PollExits needs only WF.
\* Two assumptions:
\*   - Every attempt ends (WF on AttemptEnds). maxExecutionDuration and
\*     workerCtx both cancel execCtx; this needs the hook to return once its
\*     ctx is done, and the sweep and final writes to end (finalWriteTimeout).
\*   - A row that a claim could take again and again is taken at last (SF on
\*     claiming row r). This says that the database does not fail every
\*     claim forever. It also says that no row is passed over forever: the
\*     model loops rows through retries and expired leases without end, but
\*     the store claims rows with fewer attempts first and fails a row at
\*     maxAttempts, so the code claims the other rows only finitely often.
\* No fairness: a client submits, another gateway stores, the process gets a
\* signal (ShutdownBegins), and ctx reaches its deadline (DeadlinePasses).
\* Steps that no rule waits for get none either (StartupWake, SubmitWakes,
\* LeaseRunsOut); less fairness only allows more behaviors.
Fairness ==
    /\ \A w \in Workers : WF_vars(WorkerStep(w)) /\ SF_vars(WorkerExits(w))
    /\ \A r \in Rows : SF_vars(\E w \in Workers : ClaimsRow(w, r))
    /\ WF_vars(PollTicks) /\ WF_vars(PollExits)
    /\ WF_vars(SweeperExits)
    /\ WF_vars(ShutdownSeesDone) /\ WF_vars(DrainEnds)

Spec == Init /\ [][Next]_vars /\ Fairness

-----------------------------------------------------------------------------
\* Rule 1, NoStrandedWork. While the gateway is not shutting down, a
\* claimable row is claimed at last. This covers rows that turn claimable
\* with no wake: a retry whose backoff ran out, an expired lease, a row from
\* another gateway. Harm if broken: a submission sits "accepted" or
\* "running" forever and its client polls a scan that never runs.
NoStrandedWork ==
    \A r \in Rows : (status[r] = "queued" /\ ~stopClosed) ~> (status[r] # "queued" \/ stopClosed)

\* Rule 1 for one row. No action treats a row differently because of its
\* number, so this stands for every row and is much cheaper to check.
FirstRowNotStranded ==
    (status[1] = "queued" /\ ~stopClosed) ~> (status[1] # "queued" \/ stopClosed)

\* Rule 2, QuietAfterShutdown. Once ShutdownWithContext returns, no worker
\* runs an attempt and none can claim again. Harm if broken: server.Shutdown
\* closes the store next, so a late attempt's final write is lost and a
\* late claim burns an attempt that nobody runs.
QuietAfterShutdown ==
    sh = "returned" => \A w \in Workers : pc[w] = "exited"

\* Rule 3, ShutdownReturns. ShutdownWithContext always returns, even with a
\* ctx that never ends, given that every attempt ends. Harm if broken: on
\* SIGTERM the process hangs until it is killed, and the attempts it holds
\* are not released.
ShutdownReturns ==
    sh = "waiting" ~> sh = "returned"

\* Rule 4, NoClaimAfterStopSeen. A worker whose stopCh check found stopCh
\* closed starts no new claim. The code accepts one race: a worker already
\* past the check when stopCh closes still claims, and Shutdown waits for it.
\* Harm if broken: shutdown keeps taking new work and the wait stretches
\* until its deadline cancels the attempts.
NoClaimAfterStopSeen ==
    \A w \in Workers : sawStop[w] => pc[w] \notin {"ctxcheck", "claim", "cascade", "exec"}

\* Rule 5, KnownWorkWakesIdleWorker. While serving, if a sleeping worker sits
\* beside a row the code promised a wake for, that wake is on its way. Submit
\* promises one (defaultPollInterval: "Submit wakes a worker at once"), and a
\* successful claim promises one for every row still queued (claimAndExecuteOne:
\* "another idle worker immediately claims the next queued submission").
\* Harm if broken: new work waits for the next poll tick with workers idle.
WakeOnTheWay ==
    \/ wake > 0
    \/ \E w \in Workers : pc[w] \in {"stopcheck", "ctxcheck", "claim", "cascade"}
    \/ \E r \in Rows : signalPending[r]

KnownWorkWakesIdleWorker ==
    ( /\ ~stopClosed
      /\ \E r \in Rows : status[r] = "queued" /\ announced[r]
      /\ \E w \in Workers : pc[w] = "select" )
    => WakeOnTheWay
=============================================================================
