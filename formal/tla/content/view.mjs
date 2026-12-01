// Reader words for /statechart on Content.tla. The reader is a gateway
// maintainer who asks: where are the uploaded bytes, and who still needs them?

export const title = "Life of one uploaded file";

const uploading = new Set(["uploading", "parsed"]);
const running = new Set(["claimed", "scanning", "deletedEarly"]);

export const state = (v) => {
  if (v.openedMissing) return "Provider found no bytes";
  if (v.row === "none") {
    if (uploading.has(v.hpc)) return "Upload streaming to a staging file";
    if (v.hpc === "committed") return "Bytes stored, row write in flight";
    if (v.hpc === "putFailed") return "Row write failed, client gets 500 next";
    if (v.blob) return v.blobOld ? "Bytes with no row, past the grace" : "Bytes with no row, within the grace";
    if (v.staging) return v.stagingStale ? "Staging file left, stale" : "Staging file left, fresh";
    return "Nothing stored, request failed";
  }
  if (v.row === "terminal") {
    if (v.staging) return "Finished, staging file left";
    return v.blob ? "Finished, bytes still on disk" : "Finished, bytes deleted";
  }
  if (running.has(v.wpc)) return "Running, provider reads the bytes";
  if (v.row === "accepted") return v.hpc === "putFailed" ? "Row written, client about to get 500" : "Accepted, waiting for a worker";
  return "Waiting to run again";
};

export const group = (v) => {
  if (v.openedMissing) return "broken";
  if (v.row === "none") return v.blob || v.staging ? "upload" : "clean";
  if (v.row === "terminal") return v.blob || v.staging ? "finished" : "clean";
  return "active";
};

export const colors = {
  upload: "blue",
  active: "teal",
  finished: "yellow",
  clean: "tan",
  broken: "pink",
};

const labels = {
  RejectUpload: "the request is rejected or the client leaves",
  FinishUpload: "the whole body has arrived",
  CommitUpload: "the upload is committed as the blob",
  CommitFails: "the commit fails",
  PutLands: "the row is written, the client gets 202",
  PutFails: "the row write fails",
  PutLandsButErrs: "the row is written but the write reports an error",
  AnswerPutError: "the client gets 500",
  Crash: "the gateway crashes",
  Claim: "a worker claims the submission",
  ClaimExhausted: "a claim finds no tries left and fails it",
  OpenContent: "the provider opens the bytes",
  DeleteEarly: "the worker deletes the bytes before saving",
  SaveTerminal: "the final status is saved",
  SaveTerminalFails: "the final save fails",
  SaveTerminalLandsButErrs: "the final status is saved but the save reports an error",
  DeleteContent: "the worker deletes the bytes",
  DeleteContentFails: "the worker's delete fails",
  HandBack: "the attempt is handed back (retry, lost lease, crash or shutdown)",
  ReleaseForShutdown: "the attempt is handed back (retry, lost lease, crash or shutdown)",
  SweepStaleUploads: "the sweeper removes the stale staging file",
  SweepCheck: "the sweeper finds the bytes unneeded",
  SweepLookupFails: "the sweeper's row lookup fails",
  SweepDelete: "the sweeper deletes the bytes",
  SweepDeleteFails: "the sweeper's delete fails",
  GraceElapses: "orphanGrace (5 min) passes",
  StagingGoesStale: "staleUploadAge (15 min) passes",
};

export const step = (action) => labels[action] ?? null;
