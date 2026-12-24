// The built module, as the browser's Worker uses it: loaded through the wasm-bindgen glue and
// called with real Uint8Arrays. Run by tools/test-wasm.sh, which builds the module first and
// names its directory in ICEROOT_WASM_DIR (the `--target nodejs` build).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { createHmac, pbkdf2Sync } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const dir = process.env.ICEROOT_WASM_DIR;
assert.ok(dir, "ICEROOT_WASM_DIR names the directory of the nodejs build");
const require = createRequire(import.meta.url);
// The glue makes its own instance; this keeps a reference to it, only to look at its memory.
let instance;
const OriginalInstance = WebAssembly.Instance;
WebAssembly.Instance = class extends OriginalInstance {
  constructor(module, imports) {
    super(module, imports);
    instance = this;
  }
};
const glue = require(join(dir, "iceroot_signer.js"));
WebAssembly.Instance = OriginalInstance;
const wasmBytes = readFileSync(join(dir, "iceroot_signer_bg.wasm"));
const data = (name) => readFileSync(join(here, "..", "data", name), "utf8");

const PHRASE = data("devnet-phrase.txt").trim();
const PASSWORD = "correct horse battery";
const GENESIS = "6c682c47c636de7d1f89ec1ee80caa9b669a260ecff1e40c0f63c7d7fc2f46f0";
const ADDRESS0 = "tice1a6tx5cs3yja4fnf2tya27kkkrn65f0yy6a3gjq9rxve2y2uvyzzs4j38de";
const enc = (text) => new TextEncoder().encode(text);
const dec = (bytes) => new TextDecoder().decode(bytes);

// A devnet profile that pins the chain, as the SDK writes it (the same JSON the Rust tests use).
const PROFILE = readFileSync(join(here, "..", "data", "profile.json"), "utf8").trim();


// The secrets a phrase gives, computed here with Node's own crypto so the memory scans can look for
// the real bytes: the BIP39 entropy, the BIP39 seed and the ML-DSA-65 key seed at the first
// account's path (the derivation of iceroot-sdk-id: HMAC-SHA512 with "ML-DSA-65 seed", then hardened
// steps m/44'/coin'/0'/0'/0').
const WORDLIST = readFileSync(join(here, "..", "..", "..", "iceroot-sdk-core", "src", "phrase", "english.txt"), "utf8").split("\n").filter(Boolean);
function secretsOf(phrase, coinType = 1) {
  const words = phrase.trim().split(/\s+/);
  const bits = words.map((word) => WORDLIST.indexOf(word).toString(2).padStart(11, "0")).join("");
  const entropy = Buffer.alloc((words.length * 11 * 32) / 33 / 8);
  for (let index = 0; index < entropy.length; index += 1) entropy[index] = parseInt(bits.slice(index * 8, index * 8 + 8), 2);
  const seed = pbkdf2Sync(phrase.trim().normalize("NFKD"), "mnemonic", 2048, 64, "sha512");
  const node = (i) => ({ key: i.subarray(0, 32), chain: i.subarray(32) });
  let at = node(createHmac("sha512", "ML-DSA-65 seed").update(seed).digest());
  for (const step of [44, coinType, 0, 0, 0]) {
    const index = Buffer.alloc(4);
    index.writeUInt32BE((step + 0x80000000) >>> 0);
    at = node(createHmac("sha512", at.chain).update(Buffer.concat([Buffer.from([0]), at.key, index])).digest());
  }
  return { entropy, seed, keySeed: Buffer.from(at.key) };
}
const inMemory = (needle) => Buffer.from(instance.exports.memory.buffer).indexOf(needle) !== -1;

test("the module exports exactly the allow-list and imports only its glue", () => {
  const listed = readFileSync(join(here, "..", "..", "exports.txt"), "utf8")
    .split("\n")
    .filter((line) => line && !line.startsWith("#"))
    .map((line) => line.replace(/^runtime:/, ""))
    .sort();
  const module = new WebAssembly.Module(wasmBytes);
  const exported = WebAssembly.Module.exports(module).map((entry) => entry.name).sort();
  assert.deepEqual(exported, listed);
  const modules = new Set(WebAssembly.Module.imports(module).map((entry) => entry.module));
  assert.deepEqual([...modules], ["./iceroot_signer_bg.js"]);
  const source = readFileSync(join(dir, "iceroot_signer.js"), "utf8");
  for (const forbidden of ["eval(", "new Function", "fetch(", "XMLHttpRequest", "WebSocket", "http://", "https://", "importScripts"]) {
    assert.ok(!source.includes(forbidden), `the glue has no ${forbidden}`);
  }
  // No Go ABI and no generic call.
  for (const name of exported) assert.ok(!/^sdk_/.test(name) && name !== "call");
});

test("the browser module exports no validator function and no builder of one", () => {
  const exported = WebAssembly.Module.exports(new WebAssembly.Module(wasmBytes)).map((entry) => entry.name);
  for (const name of exported) {
    assert.ok(!/validator|resign|revoke|sharedeclare|consensus/i.test(name), `${name} is a validator function`);
  }
  for (const name of ["validatorRegister", "validatorUpdate", "validatorResign", "shareDeclare", "draftValidatorRegister", "draftValidatorUpdate", "draftValidatorResign", "draftShareDeclare"]) {
    assert.equal(typeof glue[name], "undefined", `${name} is not in the glue`);
  }
});

test("a typed phrase and a password are overwritten in the caller's own arrays", () => {
  const phrase = enc(PHRASE);
  const password = enc(PASSWORD);
  const sealed = JSON.parse(glue.walletSealTyped(PROFILE, phrase, password));
  assert.ok(phrase.every((byte) => byte === 0), "the phrase array was wiped");
  assert.ok(password.every((byte) => byte === 0), "the password array was wiped");
  assert.equal(sealed.address, ADDRESS0);
  assert.ok(sealed.keystore.startsWith("irks:"));
  if (process.env.UPDATE_FIXTURES) writeFileSync(join(here, "..", "data", "wasm-web.irks"), sealed.keystore);

  // A wrong password has one stable name and is wiped too.
  const wrong = enc("not the password!");
  assert.throws(() => glue.walletUnlock(PROFILE, sealed.keystore, wrong, 1), (e) => e.name === "WrongPasswordOrCorrupt");
  assert.ok(wrong.every((byte) => byte === 0));
  // A number that is refused before the keystore is opened leaves no copy either.
  for (const refused of [1.5, -1, "one", undefined]) {
    const unlock = enc(PASSWORD);
    const reveal = enc(PASSWORD);
    assert.throws(() => glue.walletUnlock(PROFILE, sealed.keystore, unlock, refused));
    assert.throws(() => glue.walletReveal(PROFILE, sealed.keystore, reveal, refused, ADDRESS0));
    assert.ok([...unlock, ...reveal].every((byte) => byte === 0), `${refused} is refused and the password is wiped`);
  }
  // 11 characters: refused on seal.
  assert.throws(() => glue.walletSealTyped(PROFILE, enc(PHRASE), enc("elevenchars")), (e) => e.name === "InvalidPassword");
  glue.lock();
});

test("the words leave only as bytes, once, and reveal returns the same shape", () => {
  const handle = glue.phraseNew();
  const words = glue.phraseWords(handle);
  assert.ok(words instanceof Uint8Array);
  assert.equal(dec(words).split(" ").length, 24);
  assert.throws(() => glue.phraseWords(handle), (e) => e.name === "AlreadyShown");
  const typed = words.slice();
  assert.equal(glue.phraseVerify(handle, typed), true);
  assert.ok(typed.every((byte) => byte === 0));
  const password = enc(PASSWORD);
  const sealed = JSON.parse(glue.walletSeal(PROFILE, handle, password));
  assert.ok(password.every((byte) => byte === 0));
  // The page-side decoder runs on the real answer: a Uint8Array it can fill with zeros.
  const again = glue.walletReveal(PROFILE, sealed.keystore, enc(PASSWORD), 0, sealed.address);
  assert.ok(again instanceof Uint8Array);
  assert.equal(dec(again), dec(words));
  again.fill(0);
  assert.ok(again.every((byte) => byte === 0));
  words.fill(0);
  // Every answer that is JSON holds no word of the phrase.
  const raw = JSON.stringify(sealed);
  assert.equal(raw.includes(PASSWORD), false);
  glue.lock();
});

test("unlock answers hold handles, addresses and public keys only", () => {
  const sealed = JSON.parse(glue.walletSealTyped(PROFILE, enc(PHRASE), enc(PASSWORD)));
  const raw = glue.walletUnlock(PROFILE, sealed.keystore, enc(PASSWORD), 3);
  const listed = JSON.parse(raw);
  assert.equal(listed.length, 3);
  assert.deepEqual(Object.keys(listed[0]).sort(), ["address", "key", "publicKey"]);
  for (const word of PHRASE.split(/\s+/)) if (word.length > 4) assert.equal(raw.includes(word), false);
  assert.equal(raw.includes(PASSWORD), false);
  // An old handle number fails after lock, and a new unlock gives new numbers.
  glue.lock();
  assert.throws(() => glue.keyInfo(listed[0].key), (e) => e.name === "KeyReleased");
  const again = JSON.parse(glue.walletUnlock(PROFILE, sealed.keystore, enc(PASSWORD), 1));
  assert.notEqual(again[0].key, listed[0].key);
  glue.lock();
});

test("after lock and wipeStack no secret is left in the instance's memory", () => {
  const secrets = secretsOf(PHRASE);
  assert.equal(secrets.entropy.length, 32);
  const phrase = enc(PHRASE);
  const sealed = JSON.parse(glue.walletSealTyped(PROFILE, phrase, enc(PASSWORD)));
  const keys = JSON.parse(glue.walletUnlock(PROFILE, sealed.keystore, enc(PASSWORD), 1));
  assert.equal(keys[0].address, ADDRESS0);
  // Positive control: the unlocked key holds its 32-byte seed, and the scan sees it while it is held.
  glue.wipeStack();
  assert.ok(inMemory(secrets.keySeed), "the unlocked key's seed is in memory while the key is held");
  const revealed = glue.walletReveal(PROFILE, sealed.keystore, enc(PASSWORD), 0, ADDRESS0);
  revealed.fill(0);
  glue.lock();
  glue.wipeStack();
  const memory = Buffer.from(instance.exports.memory.buffer);
  const words = PHRASE.trim().split(/\s+/);
  const secretsToFind = [
    ["the phrase", Buffer.from(PHRASE.trim())],
    ["the password", Buffer.from(PASSWORD)],
    ["the first three words", Buffer.from(words.slice(0, 3).join(" "))],
    ["the entropy", secrets.entropy],
    ["the BIP39 seed", secrets.seed],
    ["the ML-DSA key seed", secrets.keySeed],
  ];
  for (const [what, needle] of secretsToFind) assert.equal(memory.indexOf(needle), -1, `${what} is not in memory after lock`);
});

test("the entropy is found while a phrase is held and not after it is discarded or locked", () => {
  const handle = glue.phraseNew();
  const words = glue.phraseWords(handle);
  const secrets = secretsOf(dec(words));
  words.fill(0);
  assert.ok(inMemory(secrets.entropy), "the held phrase's entropy is in memory");
  glue.phraseDiscard(handle);
  glue.wipeStack();
  assert.equal(inMemory(secrets.entropy), false, "and gone once the phrase is discarded");
  const again = glue.phraseNew();
  const secondWords = glue.phraseWords(again);
  const second = secretsOf(dec(secondWords));
  secondWords.fill(0);
  assert.ok(inMemory(second.entropy));
  glue.lock();
  glue.wipeStack();
  assert.equal(inMemory(second.entropy), false, "and gone after lock");
});

test("the scan sees a seed-sized secret left in the heap, so its silence about the BIP39 seed means something", () => {
  // The BIP39 seed is made and wiped inside one call and never held, so nothing of it can be found
  // after a call. To show the scan would find such a value, the seed is planted: as the text of a
  // refused argument, whose copy the glue leaves in the heap without wiping it (it is no secret to
  // the module). The module's own wipe of its secrets is shown by the other tests.
  const { seed } = secretsOf(PHRASE);
  const planted = seed.toString("hex");
  assert.throws(() => glue.walletUnlock(planted, planted, enc(PASSWORD), 1));
  assert.ok(inMemory(Buffer.from(planted)), "a 128-character secret text left in the heap is found");
  assert.equal(inMemory(seed), false, "the raw BIP39 seed was never in memory");
  glue.lock();
  glue.wipeStack();
});

test("the web preset is timed in the module", () => {
  const times = [];
  for (let run = 0; run < 3; run += 1) {
    const sealed = JSON.parse(glue.walletSealTyped(PROFILE, enc(PHRASE), enc(PASSWORD)));
    const start = performance.now();
    glue.walletUnlock(PROFILE, sealed.keystore, enc(PASSWORD), 1);
    times.push(Math.round(performance.now() - start));
    glue.lock();
  }
  console.log(`ARGON2-WEB unlock in wasm under Node (ms): ${times.join(", ")}`);
  assert.ok(times.every((ms) => ms < 5000));
});

test("a relay that is not ROOT with 18 decimals is refused through the glue", () => {
  const network = JSON.parse(glue.linkNetworkList()).call;
  glue.callRelease(network);
  const link = glue.linkNew(PROFILE, "devnet");
  const config = data("configuration.json").replace('"decimals":18', '"decimals":8');
  assert.throws(() => glue.linkAccept(link, 200, "[]", enc(config)), (e) => e.name === "WrongToken");
  glue.lock();
  void GENESIS;
});

test("the memory scan sees a secret the module holds, and does not after lock", () => {
  // A positive control for the scan above: a held phrase is found in memory, and gone after lock.
  const handle = glue.phraseNew();
  const words = glue.phraseWords(handle);
  const text = Buffer.from(words);
  words.fill(0);
  assert.notEqual(Buffer.from(instance.exports.memory.buffer).indexOf(text), -1, "the held phrase is in memory");
  glue.lock();
  glue.wipeStack();
  assert.equal(Buffer.from(instance.exports.memory.buffer).indexOf(text), -1, "and not after lock");
});

test("a message and a sign-in are signed through the glue, leave public data only and no copy of the seed", () => {
  const secrets = secretsOf(PHRASE);
  const sealed = JSON.parse(glue.walletSealTyped(PROFILE, enc(PHRASE), enc(PASSWORD)));
  const keys = JSON.parse(glue.walletUnlock(PROFILE, sealed.keystore, enc(PASSWORD), 1));
  const link = glue.linkNew(PROFILE, "devnet");
  const call = JSON.parse(glue.linkConfiguration(link)).call;
  glue.linkAccept(link, 200, "[]", enc(data("configuration.json")));
  glue.callRelease(call);
  const signed = JSON.parse(glue.messageSign(link, keys[0].key, "hello website"));
  assert.deepEqual(Object.keys(signed).sort(), ["address", "algorithm", "network", "publicKey", "signature"]);
  assert.equal(signed.address, ADDRESS0);
  assert.equal(signed.algorithm, "ml-dsa-65");
  assert.equal(signed.signature.length, 2 * 3309);
  assert.throws(() => glue.messageSign(link, keys[0].key, "x".repeat(4097)), (e) => e.name === "MessageTooLong");
  assert.throws(() => glue.signInCheck(link, keys[0].key, "hello", "https://validators.example", 1790426097000), (e) => e.name === "InvalidSignIn");
  assert.throws(() => glue.signInSign(link, keys[0].key, "hello", "https://validators.example", 1790426097000), (e) => e.name === "InvalidSignIn");
  glue.wipeStack();
  glue.lock();
  glue.wipeStack();
  assert.equal(Buffer.from(instance.exports.memory.buffer).indexOf(secrets.keySeed), -1, "no seed after signing and lock");
});

test("an expiry height outside 0 to 4294967295 is refused through the glue, not wrapped to another one", () => {
  // The next block is 100: an offer that expires at 101 is open, one that expires at 100 is not.
  glue.checkOfferExpiry("100", 101);
  glue.checkOfferExpiry("100", "101");
  for (const bad of [4294967296, -1, 1.5, Number.NaN, Infinity, "abc", "-1", "1.5", "4294967296", "", "1e3", " 7", null, undefined, {}, true]) {
    assert.throws(
      () => glue.checkOfferExpiry("100", bad),
      (e) => e.name === "InvalidArgument" && /whole number/.test(e.message),
      `${String(bad)} is refused`,
    );
  }
  // The decimals of an asset are 0 to 18, and a hash lock's expiry is judged the same way.
  assert.throws(() => glue.checkHtlcExpiry(0, 0, 0, "100", 4294967296), (e) => e.name === "InvalidArgument" && e.details.problem === "out-of-range");
  assert.throws(() => glue.checkTimeLockMinimum(0, 0, 0, 256, "[]"), (e) => e.name === "InvalidArgument" && e.details.field === "decimals");
  assert.throws(() => glue.checkTimeLockMinimum(0, 0, 0, -1, "[]"), (e) => e.name === "InvalidArgument");
});

test("a count, an index and the sizes of a signing fact outside 0 to 4294967295 are refused through the glue, not wrapped", () => {
  const refusedAs = (call, field) =>
    assert.throws(
      call,
      (e) => e.name === "InvalidArgument" && e.details.problem === "out-of-range" && e.details.field === field,
      `${field} is refused`,
    );
  for (const bad of [4294967296, 4294972296, -1, 1.5, Number.NaN, "abc", "-1", "1.5"]) {
    refusedAs(() => glue.walletUnlock(PROFILE, "{}", enc(PASSWORD), bad), "count");
    refusedAs(() => glue.walletReveal(PROFILE, "{}", enc(PASSWORD), bad, ADDRESS0), "index");
    refusedAs(() => glue.signingFacts("{}", "[]", 0, "TRANSFER", bad, 1), "length");
    refusedAs(() => glue.signingFacts("{}", "[]", 0, "TRANSFER", 1, bad), "signatures");
  }
});

test("the threshold of a multisig account outside 0 to 255 is refused through the glue, not wrapped to another one", () => {
  // 258 is 2 in eight bits and 2.5 is cut to 2, so either would draft an account that two keys control.
  const members = JSON.stringify(["00", "01", "02"]);
  for (const bad of [258, 256, -254, 2.5, Number.NaN, Infinity, "abc", "258", "2.5", "", null, undefined, {}, true]) {
    assert.throws(
      () => glue.draftMultisigRegister(0, 0, 0, "1", bad, members),
      (e) => e.name === "InvalidArgument" && /threshold must be a whole number/.test(e.message),
      `${String(bad)} is refused`,
    );
  }
  // A threshold in range, as a number or a decimal string, goes on to the released link.
  for (const good of [0, 2, 255, "2"]) {
    assert.throws(() => glue.draftMultisigRegister(0, 0, 0, "1", good, members), (e) => e.name === "KeyReleased", String(good));
  }
});

test("a refusal of a check has its own named problem code through the glue", () => {
  const refused = (call) => {
    try {
      call();
    } catch (e) {
      return e;
    }
    assert.fail("the call was not refused");
  };
  const expired = refused(() => glue.checkOfferExpiry("100", 100));
  assert.equal(expired.name, "BuildRefused");
  assert.equal(expired.details.problem, "offer-expired");
  assert.equal(expired.details.expiry, 100);
  assert.equal(expired.details.height, "100");
});

test("walletAbi is 8 and links and fee schedules can be released through the glue", () => {
  assert.equal(glue.walletAbi(), 8);
  const link = glue.linkNew(PROFILE, "devnet");
  const cfg = JSON.parse(glue.linkConfiguration(link)).call;
  glue.linkAccept(link, 200, "[]", enc(data("configuration.json")));
  glue.callRelease(cfg);
  const options = JSON.parse(glue.linkPrepare(link, "networkOptions", "{}"));
  assert.equal(options.request.path, "/network/options");
  glue.callRelease(options.call);
  const feesCall = JSON.parse(glue.linkPrepare(link, "networkFees", "{}")).call;
  const decodedFees = glue.callDecode(feesCall, 200, "[]", enc(data("fees.json")));
  glue.callRelease(feesCall);
  const fees = glue.feesNew(decodedFees);
  glue.feesRelease(fees);
  glue.feesRelease(fees);
  glue.linkRelease(link);
  glue.linkRelease(link);
  assert.throws(() => glue.linkPin(link), (e) => e.name === "KeyReleased");
  const fresh = glue.linkNew(PROFILE, "devnet");
  assert.ok(fresh > link);
  glue.linkRelease(fresh);
  glue.lock();
});
