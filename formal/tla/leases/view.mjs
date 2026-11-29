// The /statechart view of Leases.tla: one submission as its client sees it.

export const title = "Submit a package and get a verdict";

export const colors = {
  Waiting: "blue",
  Working: "teal",
  Verdict: "purple",
  Failed: "tan",
};

const busyPcs = (v) =>
  Object.keys(v.pc)
    .filter((w) => v.pc[w] !== "idle" && v.pc[w] !== "found")
    .sort((a, b) => v.att[b] - v.att[a])
    .map((w) => v.pc[w]);
const busy = (v) => busyPcs(v)[0];

const workLabel = {
  scanning: "Scanning",
  saving: "Saving the result",
  failing: "Recording a failure",
  retrying: "Scheduling a retry",
  releasing: "Handing back after a deploy",
  releasingLease: "Handing back after a deploy",
};

const rowLabel = (v) => {
  if (v.status === "completed") return "Completed";
  if (v.status === "partial") return "Partial";
  if (v.status === "failed") return "Failed";
  if (v.status === "accepted") return "Accepted, waiting for a worker";
  if (v.lease === "live") return "Waiting before it can run again";
  return "Ready to run again";
};

// With two workers busy, the newer attempt's work names the state.
export const state = (v) => {
  const work = busyPcs(v).map((p) => workLabel[p]);
  if (work.length === 0) return rowLabel(v);
  const terminal = ["completed", "partial", "failed"].includes(v.status);
  const head = terminal ? rowLabel(v) : work[0];
  const rest = terminal ? work : work.slice(1);
  return rest.length ? `${head}, while another worker is still ${rest.join(" and ").toLowerCase()}` : head;
};

export const group = (v) => {
  if (v.status === "failed") return "Failed";
  if (v.status === "completed" || v.status === "partial") return "Verdict";
  return busy(v) ? "Working" : "Waiting";
};

export const step = (action, from, to) => {
  switch (action) {
    case "Done":
      return null;
    case "FindClaimable":
      return "a worker finds it in the queue";
    case "Renew":
      return to.pc && Object.values(to.pc).includes("scanning") ? "the heartbeat renews the lease" : "the heartbeat finds the lease taken";
    case "ClaimUpdate":
      return to.status === "failed" ? "a worker finds no try left" : "a worker claims it";
    case "LocalDeadlinePasses":
      return "the worker loses its lease";
    case "LeaseRunsOut":
      return "the lease or retry delay runs out";
    case "ScanEnds":
      if (to.pc && Object.values(to.pc).includes("saving")) return "the scan finishes";
      if (Object.values(to.pc).includes("retrying")) return "a provider asks to try again";
      return "the scan fails";
    case "DeployCutsScan":
      return "a deploy cuts the scan short";
    case "SaveTry":
      if (to.status === "completed") return "every provider reported, saved";
      if (to.status === "partial") return "some providers reported, saved";
      return "the save hits a database error";
    case "FailWrite":
      return to.status === "failed" ? "the failure is saved" : "the failure save hits a database error";
    case "RetryWrite":
      return to.lease === "live" ? "the retry delay is set" : "setting the delay fails";
    case "ReleaseInterruption":
      return "the interruption is recorded";
    case "ReleaseLease":
      return to.lease === "none" ? "the lease is handed back" : "handing back fails";
    default:
      return action;
  }
};
