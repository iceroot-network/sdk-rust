#!/usr/bin/env node
// extract-ac-assets.mjs: copy the parts of Heartwood Core's asset-layer vectors that the SDK's
// builders for every operation of the asset group, for validator resignation and for swap offers
// replay, into vectors/heartwood/ac/assets.jsonl (the rule set, synthetic keys) and
// vectors/heartwood/ac-signed/assets.jsonl (the twin with real ML-DSA-65 keys), or check that the
// copies are current.
//
//   node tools/oracle/extract-ac-assets.mjs <Heartwood Core checkout> [--check]
//
// The source is the core's vectors/ac and vectors/ac-signed (format heartwood-vectors/2). Each
// source file must have the SHA-256 the core's manifest lists for it, and the vectors/ac files of
// the TRANSFER copy (vectors/heartwood/ac/transfers.jsonl) must be the same files, which proves
// that the checkout's vectors are those of the commit the mirror under vendor/heartwood records
// even where the checkout's history is shallower than that commit.
//
// Selection (every other operation and every other class is left out):
//
// - ac/ac-rules.jsonl and ac/ac-swap.jsonl: every "apply" record whose transaction is not a
//   TRANSFER (TRANSFERs are in transfers.jsonl; a SWAP only where it is accepted, forty of each
//   file), projected to the transaction description and
//   the output's fee, result, txid, unsigned_hex and length (the whole transaction, tx_hex, only
//   for a SWAP, whose unsigned bytes depend on the offer's witness);
// - ac/ac-bodies.jsonl: the "body.encode" records of every kind but TRANSFER, and the
//   "body.decode" records of those that are accepted, when their hex is at most 6000 digits;
// - ac/ac-ids.jsonl: the asset, escrow, offer and transaction ids, the hash locks and the
//   offer signing messages; ac/ac-fees.jsonl: the fee of every operation, of a swap and of a
//   time lock's units; ac/ac-swap.jsonl: the offer file and its reader;
// - ac-signed/ac-rules.jsonl and ac-signed/ac-swap.jsonl: the accepted "apply" records, at most
//   three of every kind from the first file and twenty swaps from the second, with the whole
//   transaction (tx_hex), so that the stored witness can be verified.
//
// crates/iceroot-sdk-id/tests/ac_vectors.rs replays them. --check writes nothing and fails when a
// file differs from a fresh extract.

import { createHash } from "node:crypto";
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const args = process.argv.slice(2);
const check = args.includes("--check");
const core = args.find((arg) => arg !== "--check");
if (!core) {
  console.error("usage: node tools/oracle/extract-ac-assets.mjs <Heartwood Core checkout> [--check]");
  process.exit(2);
}

const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");
const mirrored = readFileSync(join(root, "vendor/heartwood/SOURCE"), "utf8").match(/^commit: ([0-9a-f]{40})$/m);
if (!mirrored) throw new Error("vendor/heartwood/SOURCE names no commit");

// The transfers copy records the hashes of the two vectors/ac files it was taken from.
const transfersMeta = JSON.parse(
  readFileSync(join(root, "vectors/heartwood/ac/transfers.jsonl"), "utf8").split("\n", 1)[0],
).meta;

function load(dirName, file, manifestSet) {
  const bytes = readFileSync(join(core, "vectors", dirName, file));
  const digest = sha256(bytes);
  const listed = manifestSet.get(file);
  if (listed !== digest) throw new Error(`${dirName}/${file} is not the file the core's manifest lists`);
  const records = bytes
    .toString("utf8")
    .split("\n")
    .filter((line) => line !== "")
    .map((line) => ({ line, record: JSON.parse(line) }))
    .filter(({ record }) => record.op !== "meta");
  return { digest, records };
}

function manifestOf(dirName) {
  const manifest = JSON.parse(readFileSync(join(core, "vectors", dirName, "manifest.json"), "utf8"));
  return { manifest, files: new Map(manifest.files.map((entry) => [entry.file, entry.sha256])) };
}

const ac = manifestOf("ac");
const signed = manifestOf("ac-signed");
const files = {};
const take = (dirName, file, set) => {
  const loaded = load(dirName, file, set.files);
  files[`${dirName}/${file}`] = loaded.digest;
  return loaded.records;
};

for (const name of ["ac-bodies.jsonl", "ac-rules.jsonl"]) {
  if (transfersMeta.files[name] !== files[`ac/${name}`] && transfersMeta.files[name] !== ac.files.get(name)) {
    throw new Error(`${name} differs from the file the TRANSFER copy was taken from`);
  }
}

function project(record, wholeFor) {
  const output = record.output;
  const kept = { fee: output.fee, result: output.result, tx_length: output.tx_length, txid: output.txid, unsigned_hex: output.unsigned_hex };
  // The longest records give the whole transaction only (`T = U ‖ W`, the unsigned bytes first).
  if (wholeFor.has(record.input.transaction.kind) || output.unsigned_hex === null) kept.tx_hex = output.tx_hex;
  for (const key of Object.keys(kept)) if (kept[key] === undefined) delete kept[key];
  return JSON.stringify({
    class: record.class,
    id: record.id,
    input: { transaction: record.input.transaction },
    note: record.note,
    op: record.op,
    output: kept,
  });
}

const apply = (record) => record.op === "apply" && record.input?.transaction?.kind !== "transfer";
const lines = [];
const SWAP = new Set(["swap"]);
// A SWAP's whole transaction is about 16 KB: the first 40 accepted ones of each file are kept, so that the copy stays small. The refused ones state their code only.
let keptSwaps = 0;
const swapLine = (record) => {
  if (record.input.transaction.kind !== "swap") return project(record, SWAP);
  if (record.output?.result?.ok !== true || keptSwaps >= 40) return null;
  keptSwaps += 1;
  return project(record, SWAP);
};
for (const { record } of take("ac", "ac-rules.jsonl", ac)) {
  if (!apply(record)) continue;
  const line = swapLine(record);
  if (line !== null) lines.push(line);
}
keptSwaps = 0;
for (const { record } of take("ac", "ac-swap.jsonl", ac)) {
  if (!apply(record)) continue;
  const line = swapLine(record);
  if (line !== null) lines.push(line);
}
const bodyKind = (record) => record.input?.kind ?? record.input?.body?.kind ?? null;
for (const { line, record } of take("ac", "ac-bodies.jsonl", ac)) {
  if (record.op === "body.encode" && record.input?.kind !== "transfer") lines.push(line);
  if (
    record.op === "body.decode" &&
    record.input?.kind !== "transfer" &&
    record.output?.body !== undefined &&
    (record.input?.hex ?? "").length <= 6000
  ) {
    lines.push(line);
  }
}
const ID_OPS = new Set(["id.asset", "id.entry", "id.htlc", "id.offer", "id.offer_change", "id.tx", "hash_lock", "sm.offer"]);
for (const { line, record } of take("ac", "ac-ids.jsonl", ac)) if (ID_OPS.has(record.op)) lines.push(line);
const FEE_OPS = new Set(["fee.tx", "fee.swap", "fee.units", "fee.surcharge", "fee.floor", "fee.allowance"]);
for (const { line, record } of take("ac", "ac-fees.jsonl", ac)) if (FEE_OPS.has(record.op)) lines.push(line);
// ac-swap is read a second time for its offer files, and its fresh read must not be counted twice.
const swapRecords = load("ac", "ac-swap.jsonl", ac.files).records;
for (const { line, record } of swapRecords) if (record.op === "offer.file" || record.op === "offer.file_parse") lines.push(line);

const signedLines = [];
const perKind = new Map();
for (const { record } of take("ac-signed", "ac-rules.jsonl", signed)) {
  if (!apply(record) || record.output?.result?.ok !== true) continue;
  const kind = record.input.transaction.kind;
  if ((perKind.get(kind) ?? 0) >= 3) continue;
  perKind.set(kind, (perKind.get(kind) ?? 0) + 1);
  signedLines.push(project(record, new Set([kind])));
}
let swaps = 0;
for (const { record } of take("ac-signed", "ac-swap.jsonl", signed)) {
  if (!apply(record) || record.output?.result?.ok !== true || swaps >= 20) continue;
  swaps += 1;
  signedLines.push(project(record, SWAP));
}

const meta = (selection) =>
  JSON.stringify({
    meta: {
      format: ac.manifest.format,
      source: "Heartwood Core, vectors/ac and vectors/ac-signed",
      commit: mirrored[1],
      spec_sha256: ac.manifest.spec_sha256,
      files,
      selection,
    },
  });
const outputs = [
  [
    join(root, "vectors", "heartwood", "ac", "assets.jsonl"),
    [
      meta(
        "apply records of every operation but TRANSFER (ac-rules, ac-swap), body.encode and accepted body.decode records (ac-bodies), ids, hash locks and offer messages (ac-ids), fees (ac-fees), offer files (ac-swap)",
      ),
      ...lines,
    ],
  ],
  [
    join(root, "vectors", "heartwood", "ac-signed", "assets.jsonl"),
    [meta("accepted apply records of every operation with their whole transaction, three of a kind from ac-rules and twenty swaps from ac-swap, of ac-signed"), ...signedLines],
  ],
];

let failed = false;
for (const [target, content] of outputs) {
  const out = content.join("\n") + "\n";
  if (check) {
    let current = "";
    try {
      current = readFileSync(target, "utf8");
    } catch {
      // Missing: differs.
    }
    if (current !== out) {
      console.error(`${target} differs from a fresh extract`);
      failed = true;
    } else {
      console.log(`${target} is current: ${content.length - 1} records`);
    }
  } else {
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, out);
    console.log(`wrote ${target}: ${content.length - 1} records, sha256 ${sha256(out)}`);
  }
}
if (failed) process.exit(1);
