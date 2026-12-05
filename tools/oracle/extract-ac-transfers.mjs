#!/usr/bin/env node
// extract-ac-transfers.mjs: copy Heartwood Core's vectors of the TRANSFER body (ROOT and other
// assets) into vectors/heartwood/ac/transfers.jsonl, or check that the copy is current.
//
//   node tools/oracle/extract-ac-transfers.mjs <Heartwood Core checkout> [--check]
//
// The source is the core's asset-layer vectors (vectors/ac, format heartwood-vectors/2), generated
// by the core's own vector tooling from docs/spec/assets.md. The checkout must be at the commit the
// mirror under vendor/heartwood records (vendor/heartwood/SOURCE), and each source file must have
// the SHA-256 the core's vectors/ac/manifest.json lists for it.
//
// The copy is a meta line naming the commit, the specification's hash and the source files'
// hashes, then the selected records, each line byte for byte as it is in the source file, in file
// order:
//
// - ac-bodies.jsonl: every record whose input kind is "transfer" (bodies encoded and decoded,
//   with and without the asset release);
// - ac-rules.jsonl: every "apply" record of a "transfer" whose fee the record states (the output's
//   "fee", or a fee given as a number with no "fee_extra"), and every one the decoder refuses
//   before any state is read (amount_zero, amount_overflow, asset_not_accepted, nonce_zero).
//
// crates/iceroot-sdk-id/tests/asset_vectors.rs replays them through the SDK's builder. --check
// writes nothing and fails when the file differs from a fresh extract.

import { createHash } from "node:crypto";
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const args = process.argv.slice(2);
const check = args.includes("--check");
const core = args.find((arg) => arg !== "--check");
if (!core) {
  console.error("usage: node tools/oracle/extract-ac-transfers.mjs <Heartwood Core checkout> [--check]");
  process.exit(2);
}

const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");

const mirrored = readFileSync(join(root, "vendor/heartwood/SOURCE"), "utf8").match(/^commit: ([0-9a-f]{40})$/m);
if (!mirrored) throw new Error("vendor/heartwood/SOURCE names no commit");
const commit = execFileSync("git", ["-C", core, "rev-parse", "HEAD"], { encoding: "utf8" }).trim();
if (commit !== mirrored[1]) {
  throw new Error(`the checkout is at ${commit}, the mirror at ${mirrored[1]}`);
}
const status = execFileSync("git", ["-C", core, "status", "--porcelain", "--", "vectors/ac"], { encoding: "utf8" });
if (status.trim() !== "") throw new Error("the checkout's vectors/ac has changes");

const dir = join(core, "vectors", "ac");
const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
const listed = new Map(manifest.files.map((entry) => [entry.file, entry.sha256]));

const DECODE_REFUSALS = new Set(["amount_zero", "amount_overflow", "asset_not_accepted", "nonce_zero"]);
const selections = {
  "ac-bodies.jsonl": (record) => record.input?.kind === "transfer",
  "ac-rules.jsonl": (record) => {
    const transaction = record.input?.transaction;
    if (record.op !== "apply" || transaction?.kind !== "transfer") return false;
    const output = record.output;
    const statedFee = output.fee !== undefined || (transaction.fee !== "auto" && transaction.fee_extra === undefined);
    return statedFee || DECODE_REFUSALS.has(output.result?.error);
  },
};

const files = {};
const lines = [];
for (const [file, select] of Object.entries(selections)) {
  const bytes = readFileSync(join(dir, file));
  const digest = sha256(bytes);
  if (listed.get(file) !== digest) throw new Error(`${file} is not the file the core's manifest lists`);
  files[file] = digest;
  const text = bytes.toString("utf8");
  for (const line of text.split("\n")) {
    if (line === "") continue;
    const record = JSON.parse(line);
    if (record.op === "meta") continue;
    if (select(record)) lines.push(line);
  }
}

const meta = {
  meta: {
    format: manifest.format,
    source: "Heartwood Core, vectors/ac",
    commit,
    spec_sha256: manifest.spec_sha256,
    files,
    selection: "TRANSFER bodies of ac-bodies; TRANSFER apply records of ac-rules with a stated fee or a decode refusal",
  },
};
const out = [JSON.stringify(meta), ...lines].join("\n") + "\n";
const target = join(root, "vectors", "heartwood", "ac", "transfers.jsonl");
if (check) {
  let current = "";
  try {
    current = readFileSync(target, "utf8");
  } catch {
    // Missing: differs.
  }
  if (current !== out) {
    console.error("vectors/heartwood/ac/transfers.jsonl differs from a fresh extract");
    process.exit(1);
  }
  console.log(`vectors/heartwood/ac/transfers.jsonl is current: ${lines.length} records`);
} else {
  mkdirSync(dirname(target), { recursive: true });
  writeFileSync(target, out);
  console.log(`wrote ${lines.length} records, sha256 ${sha256(out)}`);
}
