//! No copy of an account's secret is left in the module's linear memory once its key is released.
//!
//! The host (Go, under WebAssembly) calls the module through the four exports of the ABI, and the
//! module's stack and heap are the same linear memory the host can read. This test is a host: it
//! drives the exports as the Go package does (allocate, write the request, call, clear, wipe the
//! stack) and then searches all of the memory for the secrets it sent. A secret is searched for in
//! its raw bytes and in the hex text it crosses the boundary in. It is never held whole in the
//! test: every secret is stored masked and compared byte by byte, so a match is a copy the module
//! made. Each case first finds the secret while its key is live, which shows the search can see it.
//! A secret is looked for whole and also in pieces (16 bytes from offset 8 of the secret): a block
//! the allocator has freed keeps the rest of itself but not its first 8 bytes, which the allocator
//! reuses, so a copy that was cut short can only be seen by a piece.
//!
//! The allocator of the test binary also looks at every block as it is freed, while a case watches
//! for secrets: a block that is freed still holding 8 bytes of a secret (16 characters of its hex)
//! was not wiped, whatever later calls did to the memory it lies in. That sees a copy made by a
//! buffer that grew, or by a parser, however the heap is reused afterwards.
//!
//! The test is for the WebAssembly target only: natively the stack is not in the memory searched.
//! It is built and run by the vector-runner harness of the Go package.
#![cfg(target_arch = "wasm32")]
#![allow(
    unsafe_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use iceroot_sdk_ffi as _;
use serde_json::Value;

unsafe extern "C" {
    fn sdk_alloc(len: u32) -> u32;
    fn sdk_call() -> u64;
    fn sdk_clear();
    fn sdk_wipe_stack();
}

const MASK: [u8; 64] = [
    41, 114, 187, 4, 77, 150, 223, 40, 113, 186, 3, 76, 149, 222, 39, 112, 185, 2, 75, 148, 221,
    38, 111, 184, 1, 74, 147, 220, 37, 110, 183, 0, 73, 146, 219, 36, 109, 182, 255, 72, 145, 218,
    35, 108, 181, 254, 71, 144, 217, 34, 107, 180, 253, 70, 143, 216, 33, 106, 179, 252, 69, 142,
    215, 32,
];
/// The recovery phrase.
const PHRASE: [u8; 151] = [
    74, 30, 222, 101, 35, 182, 177, 65, 18, 223, 35, 35, 226, 176, 7, 21, 203, 109, 56, 253, 178,
    72, 79, 223, 96, 39, 246, 252, 77, 11, 219, 108, 38, 178, 185, 65, 12, 213, 151, 104, 226, 179,
    71, 9, 149, 147, 38, 226, 187, 78, 14, 148, 143, 35, 252, 187, 84, 15, 147, 159, 44, 248, 190,
    76, 9, 19, 210, 118, 61, 249, 173, 92, 81, 201, 108, 34, 242, 254, 79, 17, 215, 102, 107, 241,
    176, 68, 0, 220, 120, 106, 240, 176, 68, 23, 151, 110, 44, 231, 175, 86, 12, 218, 223, 36, 244,
    179, 80, 25, 199, 155, 103, 226, 182, 79, 10, 218, 158, 35, 175, 177, 76, 26, 193, 147, 51,
    235, 247, 73, 71, 17, 212, 105, 40, 182, 184, 77, 31, 200, 102, 108, 226, 177, 85, 27, 153, 97,
    57, 251, 168, 69, 7,
];
/// The BIP39 passphrase.
const PASSPHRASE: [u8; 22] = [
    68, 23, 214, 107, 63, 239, 255, 91, 18, 219, 109, 108, 229, 191, 84, 3, 201, 106, 57, 245, 174,
    67,
];
/// The BIP39 seed.
const SEED64: [u8; 64] = [
    112, 32, 82, 174, 19, 105, 188, 249, 110, 22, 20, 247, 184, 247, 160, 120, 191, 76, 211, 29,
    134, 241, 56, 103, 1, 211, 186, 6, 150, 81, 11, 230, 46, 145, 159, 107, 8, 202, 194, 246, 96,
    144, 214, 109, 17, 15, 92, 249, 153, 64, 61, 170, 194, 28, 199, 103, 82, 101, 159, 15, 245,
    107, 166, 44,
];
/// The key of the node after master.
const NODE0_KEY: [u8; 32] = [
    209, 155, 243, 127, 255, 55, 141, 131, 183, 62, 229, 97, 237, 119, 178, 229, 69, 105, 36, 182,
    110, 76, 134, 197, 181, 203, 162, 141, 203, 37, 84, 215,
];
/// The chain code of the node after master.
const NODE0_CHAIN_CODE: [u8; 32] = [
    37, 45, 9, 89, 161, 163, 141, 131, 253, 108, 126, 207, 111, 7, 214, 230, 64, 157, 33, 176, 32,
    8, 40, 111, 208, 141, 43, 50, 129, 54, 14, 197,
];
/// The key of the node after 44'.
const NODE1_KEY: [u8; 32] = [
    182, 249, 67, 246, 59, 97, 209, 3, 195, 112, 104, 254, 173, 92, 190, 255, 164, 188, 110, 62,
    206, 93, 147, 88, 207, 15, 4, 44, 97, 56, 75, 16,
];
/// The chain code of the node after 44'.
const NODE1_CHAIN_CODE: [u8; 32] = [
    114, 151, 249, 43, 23, 243, 93, 25, 246, 174, 102, 41, 51, 185, 198, 216, 184, 236, 57, 255,
    74, 211, 96, 79, 10, 197, 45, 156, 176, 170, 47, 50,
];
/// The key of the node after 1'.
const NODE2_KEY: [u8; 32] = [
    205, 190, 32, 143, 4, 242, 22, 171, 232, 46, 130, 1, 112, 9, 200, 98, 117, 251, 79, 251, 234,
    185, 201, 187, 238, 177, 115, 68, 130, 16, 180, 254,
];
/// The chain code of the node after 1'.
const NODE2_CHAIN_CODE: [u8; 32] = [
    48, 35, 154, 114, 141, 212, 29, 244, 119, 28, 243, 250, 44, 208, 148, 6, 231, 230, 223, 197,
    222, 55, 3, 110, 9, 189, 125, 251, 179, 201, 173, 32,
];
/// The key of the node after 0'.
const NODE3_KEY: [u8; 32] = [
    43, 64, 46, 113, 12, 97, 165, 98, 24, 203, 118, 217, 173, 225, 116, 230, 155, 198, 85, 140, 60,
    252, 30, 183, 161, 49, 22, 144, 168, 109, 210, 109,
];
/// The chain code of the node after 0'.
const NODE3_CHAIN_CODE: [u8; 32] = [
    247, 59, 110, 173, 5, 24, 11, 253, 179, 178, 202, 59, 131, 16, 64, 53, 159, 255, 115, 80, 16,
    206, 189, 13, 23, 187, 105, 240, 161, 154, 74, 11,
];
/// The key of the node after 0'.
const NODE4_KEY: [u8; 32] = [
    110, 199, 41, 121, 9, 214, 247, 121, 89, 202, 121, 109, 151, 177, 227, 27, 214, 13, 97, 125,
    173, 1, 111, 132, 204, 111, 4, 207, 111, 168, 105, 36,
];
/// The chain code of the node after 0'.
const NODE4_CHAIN_CODE: [u8; 32] = [
    169, 248, 183, 135, 45, 208, 61, 219, 184, 224, 70, 113, 73, 162, 169, 12, 188, 255, 27, 76, 0,
    197, 73, 238, 70, 232, 101, 249, 97, 31, 7, 181,
];
/// The key of the node after 1' (the account seed).
const NODE5_KEY: [u8; 32] = [
    212, 40, 47, 142, 56, 67, 104, 172, 142, 95, 203, 141, 53, 136, 211, 144, 159, 191, 149, 179,
    77, 1, 110, 184, 199, 84, 1, 140, 20, 145, 5, 192,
];
/// The chain code of the node after 1'.
const NODE5_CHAIN_CODE: [u8; 32] = [
    192, 99, 73, 209, 116, 142, 239, 226, 29, 64, 4, 40, 27, 37, 178, 77, 68, 12, 224, 231, 230,
    67, 41, 177, 122, 77, 96, 31, 51, 198, 222, 235,
];

/// The 32 bytes of entropy the recovery phrase encodes: what a keystore of the phrase holds.
const ENTROPY: [u8; 32] = [
    3, 32, 21, 124, 107, 195, 45, 253, 245, 100, 60, 203, 35, 58, 129, 114, 117, 240, 154, 6, 196,
    119, 251, 87, 247, 164, 170, 219, 13, 172, 136, 97,
];
/// The password of the keystore of the phrase.
const KEYSTORE_PASSWORD: [u8; 36] = [
    72, 82, 208, 97, 52, 229, 171, 71, 3, 223, 35, 60, 244, 173, 84, 7, 214, 112, 47, 180, 179, 67,
    25, 221, 115, 106, 251, 185, 73, 10, 151, 119, 33, 253, 183, 65,
];
/// A password that is not the keystore's.
const OTHER_PASSWORD: [u8; 33] = [
    83, 23, 217, 118, 44, 182, 174, 93, 24, 214, 119, 108, 248, 191, 87, 28, 220, 34, 36, 230, 190,
    78, 14, 202, 101, 106, 255, 189, 75, 26, 210, 114, 39,
];

/// The allocator of the test binary: the system's, except that a block grown by `realloc` is always
/// moved (the allocator is allowed to), and that, while a case watches, a block that is freed
/// without having been wiped is counted when it still holds
///
/// * the text of an answer `{"result":"<words>"}` ([`WATCH`], [`LEFT`]), or
/// * a piece of a watched secret ([`SEEDS`], [`DERIVATION`], [`ARABIC`], [`EXPOSED`]).
///
/// A buffer that grows while a secret is written into it must not leave the text behind in the
/// block it left.
struct Watching;

static WATCH: AtomicBool = AtomicBool::new(false);
static LEFT: AtomicUsize = AtomicUsize::new(0);
/// The numbers of the generated seeds watched: from, and the end (not included); 0 for none.
static SEEDS_FROM: AtomicUsize = AtomicUsize::new(0);
static SEEDS_END: AtomicUsize = AtomicUsize::new(0);
/// Whether the secrets of the derivation from a phrase are watched.
static DERIVATION: AtomicBool = AtomicBool::new(false);
/// Whether the secrets of a keystore (its phrase's entropy and the passwords) are watched.
static KEYSTORE: AtomicBool = AtomicBool::new(false);
/// Whether the text a long passphrase normalizes to is watched.
static ARABIC: AtomicBool = AtomicBool::new(false);
/// The blocks freed holding a piece of a watched secret, and the first one's name.
static EXPOSED: AtomicUsize = AtomicUsize::new(0);
static FIRST: AtomicUsize = AtomicUsize::new(usize::MAX);

/// What a passphrase of the Arabic ligature U+FDFA (3 bytes) becomes under NFKD (33 bytes).
const NORMALIZED: &[u8] = "صلى الله عليه وسلم".as_bytes();

/// Whether the block holds `"result":"` followed by at least 100 bytes of lower-case letters and
/// spaces: the text of a phrase.
fn holds_phrase(block: *const u8, size: usize) -> bool {
    const KEY: &[u8] = br#""result":""#;
    // SAFETY: the block is the live allocation being freed.
    let bytes = unsafe { core::slice::from_raw_parts(block, size) };
    bytes.windows(KEY.len()).enumerate().any(|(at, window)| {
        window == KEY
            && bytes[at + KEY.len()..]
                .iter()
                .take_while(|byte| byte.is_ascii_lowercase() || **byte == b' ')
                .count()
                >= 100
    })
}

/// Whether `bytes` holds a piece of `source`: 8 bytes of its raw form, or 16 characters of its
/// hex text, from any multiple of that length.
fn holds_piece(bytes: &[u8], source: &dyn Source) -> bool {
    [(Form::Raw, 8), (Form::Hex, 16)]
        .into_iter()
        .any(|(form, piece)| {
            (0..form.len(source)).step_by(piece).any(|start| {
                // The piece's first byte is looked for first, so that a long block (the memory of a
                // key derivation) is read once per piece and not compared byte by byte.
                let first = form.byte(source, start);
                start + piece <= form.len(source)
                    && bytes.windows(piece).any(|window| {
                        window.first() == Some(&first)
                            && window
                                .iter()
                                .enumerate()
                                .all(|(at, byte)| *byte == form.byte(source, start + at))
                    })
            })
        })
}

/// The index of the first watched secret that the freed block still holds.
fn exposed(block: *const u8, size: usize) -> Option<usize> {
    // SAFETY: the block is the live allocation being freed.
    let bytes = unsafe { core::slice::from_raw_parts(block, size) };
    let end = SEEDS_END.load(Ordering::Relaxed);
    if end > 0 {
        for number in SEEDS_FROM.load(Ordering::Relaxed)..end {
            if holds_piece(bytes, &Generated(number)) {
                return Some(number);
            }
        }
    }
    if DERIVATION.load(Ordering::Relaxed) {
        for (at, (_, source)) in SECRETS.iter().enumerate() {
            if holds_piece(bytes, source) {
                return Some(1000 + at);
            }
        }
    }
    if KEYSTORE.load(Ordering::Relaxed) {
        for (at, (_, source)) in KEYSTORE_SECRETS.iter().enumerate() {
            if holds_piece(bytes, source) {
                return Some(3000 + at);
            }
        }
    }
    if ARABIC.load(Ordering::Relaxed) {
        for piece in [&NORMALIZED[..16], &b"mnemonic"[..]] {
            if bytes.windows(piece.len()).any(|window| window == piece) {
                return Some(2000);
            }
        }
    }
    None
}

// SAFETY: every method defers to the system allocator, with the same layout and pointer.
unsafe impl GlobalAlloc for Watching {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        if WATCH.load(Ordering::Relaxed) && holds_phrase(block, layout.size()) {
            LEFT.fetch_add(1, Ordering::Relaxed);
        }
        if layout.size() >= 8
            && let Some(which) = exposed(block, layout.size())
        {
            EXPOSED.fetch_add(1, Ordering::Relaxed);
            let _ = FIRST.compare_exchange(usize::MAX, which, Ordering::Relaxed, Ordering::Relaxed);
        }
        unsafe { System.dealloc(block, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Watching = Watching;

/// Starts watching, so that a block freed with a piece of a secret in it is counted.
fn watch_start() {
    EXPOSED.store(0, Ordering::Relaxed);
    FIRST.store(usize::MAX, Ordering::Relaxed);
}

/// Watches the generated seeds `from` to `to`, both included.
fn watch_seeds(from: usize, to: usize) {
    watch_start();
    SEEDS_FROM.store(from, Ordering::Relaxed);
    SEEDS_END.store(to + 1, Ordering::Relaxed);
}

/// Stops watching and returns a message when a block was freed holding a piece of a secret.
fn unwatch() -> String {
    SEEDS_END.store(0, Ordering::Relaxed);
    DERIVATION.store(false, Ordering::Relaxed);
    KEYSTORE.store(false, Ordering::Relaxed);
    ARABIC.store(false, Ordering::Relaxed);
    match EXPOSED.swap(0, Ordering::Relaxed) {
        0 => String::new(),
        blocks => format!(
            "{blocks} block(s) freed holding a piece of a secret without being wiped, the first of secret {} (1000 and up: the derivation, 3000 and up: the keystore)",
            FIRST.load(Ordering::Relaxed)
        ),
    }
}

/// Bytes that are never held whole: a masked constant or a formula.
trait Source {
    fn len(&self) -> usize;
    fn byte(&self, at: usize) -> u8;
}

struct Masked(&'static [u8]);

impl Source for Masked {
    fn len(&self) -> usize {
        self.0.len()
    }
    fn byte(&self, at: usize) -> u8 {
        // The compiler is not allowed to fold the masked constant back into the plain secret.
        std::hint::black_box(self.0)[at] ^ std::hint::black_box(&MASK)[at % MASK.len()]
    }
}

/// The 32-byte seed number `n`: no run of equal bytes, and different for every `n`.
struct Generated(usize);

impl Source for Generated {
    fn len(&self) -> usize {
        32
    }
    fn byte(&self, at: usize) -> u8 {
        let n = self.0 * 131 + at * 29 + 7;
        (n * 197 % 251) as u8 ^ (at as u8).wrapping_mul(53)
    }
}

/// How a secret is written into, or looked for in, memory.
#[derive(Clone, Copy, PartialEq)]
enum Form {
    Raw,
    Hex,
}

const DIGITS: &[u8; 16] = b"0123456789abcdef";

impl Form {
    fn name(self) -> &'static str {
        match self {
            Form::Raw => "raw",
            Form::Hex => "hex",
        }
    }
    fn len(self, source: &dyn Source) -> usize {
        match self {
            Form::Raw => source.len(),
            Form::Hex => 2 * source.len(),
        }
    }
    fn byte(self, source: &dyn Source, at: usize) -> u8 {
        match self {
            Form::Raw => source.byte(at),
            Form::Hex => {
                let byte = source.byte(at / 2);
                DIGITS[usize::from(if at.is_multiple_of(2) {
                    byte >> 4
                } else {
                    byte & 15
                })]
            }
        }
    }
}

enum Part<'a> {
    Text(&'a str),
    Secret(&'a dyn Source, Form),
}

fn read(address: usize) -> u8 {
    // SAFETY: the address is inside the linear memory, which is always readable.
    unsafe { core::ptr::read_volatile(address as *const u8) }
}

fn memory_len() -> usize {
    core::arch::wasm32::memory_size::<0>() * 65536
}

/// Where in memory the secret is, as bytes below the frame of the calling test (a negative number
/// is above it).
fn find(source: &dyn Source, form: Form) -> Vec<i64> {
    let marker = 0u8;
    let here = std::hint::black_box(&marker) as *const u8 as usize as i64;
    let wanted = form.len(source);
    let first = form.byte(source, 0);
    let mut found = Vec::new();
    // Address 0 is the null pointer of Rust and is never an object.
    for address in 1..memory_len().saturating_sub(wanted) {
        if read(address) == first
            && (1..wanted).all(|at| read(address + at) == form.byte(source, at))
        {
            found.push(here - address as i64);
        }
    }
    found
}

thread_local! {
    /// An address in the frame of the last [`call`]: `sdk_wipe_stack` clears the stack below it.
    static CALLER: Cell<usize> = const { Cell::new(0) };
}

/// Sends one request as the Go package does and returns the answer, then clears the buffers and
/// wipes the stack.
fn call(parts: &[Part]) -> Value {
    call_looking(parts, &|| ())
}

/// As [`call`], running `look` once the request is in the input buffer and before the module reads
/// it (the call wipes the buffer when it ends): it shows what the search can find.
fn call_looking(parts: &[Part], look: &dyn Fn()) -> Value {
    let frame = 0u8;
    CALLER.set(std::hint::black_box(&frame) as *const u8 as usize);
    let length: usize = parts
        .iter()
        .map(|part| match part {
            Part::Text(text) => text.len(),
            Part::Secret(source, form) => form.len(*source),
        })
        .sum();
    let answer = unsafe {
        let buffer = sdk_alloc(length as u32) as usize;
        assert_ne!(buffer, 0, "no input buffer");
        let mut at = 0;
        for part in parts {
            match part {
                Part::Text(text) => {
                    for byte in text.bytes() {
                        core::ptr::write_volatile((buffer + at) as *mut u8, byte);
                        at += 1;
                    }
                }
                Part::Secret(source, form) => {
                    for index in 0..form.len(*source) {
                        core::ptr::write_volatile(
                            (buffer + at) as *mut u8,
                            form.byte(*source, index),
                        );
                        at += 1;
                    }
                }
            }
        }
        look();
        let result = sdk_call();
        let (pointer, size) = ((result >> 32) as usize, (result & 0xffff_ffff) as usize);
        assert!(size > 0, "no answer");
        let answer = core::slice::from_raw_parts(pointer as *const u8, size).to_vec();
        sdk_clear();
        sdk_wipe_stack();
        answer
    };
    serde_json::from_slice(&answer).unwrap()
}

fn handle(answer: &Value) -> u64 {
    answer["result"]["handle"]
        .as_u64()
        .unwrap_or_else(|| panic!("no handle: {answer}"))
}

fn release(handle: u64) {
    let request = format!(r#"{{"op":"idKeyRelease","key":{handle}}}"#);
    let answer = call(&[Part::Text(&request)]);
    assert!(answer["result"].is_null(), "{answer}");
}

fn from_seed(seed: &dyn Source) -> u64 {
    handle(&call(&[
        Part::Text(r#"{"op":"idKeySeed","hrp":"tice","seed":""#),
        Part::Secret(seed, Form::Hex),
        Part::Text(r#""}"#),
    ]))
}

/// A part of a secret: `len` bytes from `from`.
struct Piece<'a>(&'a dyn Source, usize, usize);

impl Source for Piece<'_> {
    fn len(&self) -> usize {
        self.2
    }
    fn byte(&self, at: usize) -> u8 {
        self.0.byte(self.1 + at)
    }
}

/// Where the secret is in memory, whole or in a piece (16 bytes from offset 8, which a freed
/// block keeps when the allocator has used its first 8 bytes), in either form, as a message.
/// Empty when it is nowhere.
fn copies(source: &dyn Source) -> String {
    let mut found = Vec::new();
    for form in [Form::Raw, Form::Hex] {
        let whole = find(source, form);
        if !whole.is_empty() {
            found.push(format!("whole {}: {whole:?}", form.name()));
        }
        if source.len() >= 24 {
            let piece = find(&Piece(source, 8, 16), form);
            if !piece.is_empty() {
                found.push(format!("piece {}: {piece:?}", form.name()));
            }
        }
    }
    found.join(", ")
}

#[test]
fn a_released_account_seed_leaves_no_copy_in_memory() {
    let seed = Generated(0);
    watch_seeds(0, 0);
    let key = from_seed(&seed);
    // The live key holds the seed: the search can see it.
    assert!(
        !find(&seed, Form::Raw).is_empty(),
        "the live key's seed was not found"
    );
    assert!(
        find(&seed, Form::Hex).is_empty() && find(&Piece(&seed, 8, 16), Form::Hex).is_empty(),
        "the request's hex: {}",
        copies(&seed)
    );
    release(key);
    let left = copies(&seed);
    assert!(left.is_empty(), "seed after the key is released: {left}");
    let freed = unwatch();
    assert!(freed.is_empty(), "{freed}");
}

#[test]
fn thirty_two_released_account_seeds_leave_no_copy_in_memory() {
    let seeds: Vec<Generated> = (1..=32).map(Generated).collect();
    watch_seeds(1, 32);
    let keys: Vec<u64> = seeds.iter().map(|seed| from_seed(seed)).collect();
    for seed in &seeds {
        assert!(
            !find(seed, Form::Raw).is_empty(),
            "a live key's seed was not found"
        );
    }
    for key in keys.iter().rev() {
        release(*key);
    }
    // Later calls, as the host makes them, reuse the memory the keys held.
    let phrase = call(&[Part::Text(r#"{"op":"phraseGenerate"}"#)]);
    assert!(phrase["result"].is_string(), "{phrase}");
    for (number, seed) in seeds.iter().enumerate() {
        let left = copies(seed);
        assert!(
            left.is_empty(),
            "seed {} after its key is released: {left}",
            number + 1
        );
    }
    let freed = unwatch();
    assert!(freed.is_empty(), "{freed}");
}

/// Bytes held masked in memory the test owns: a value learnt from an answer, never held whole.
/// It lives on the stack, in an array: a heap buffer would take the place of a block freed by
/// the call and hide a copy left in it.
struct Learnt {
    masked: [u8; 512],
    length: usize,
}

impl Source for Learnt {
    fn len(&self) -> usize {
        self.length
    }
    fn byte(&self, at: usize) -> u8 {
        self.masked[at] ^ MASK[at % MASK.len()]
    }
}

/// Asks for a new recovery phrase and returns it masked, as the host would read it from the answer
/// before it clears the buffers and wipes the stack. The test never holds the phrase whole: it
/// reads it from the answer's own buffer, `{"result":"<phrase>"}`, into a masked copy.
fn generated_phrase() -> Learnt {
    const HEAD: usize = r#"{"result":""#.len();
    const TAIL: usize = r#""}"#.len();
    let request = br#"{"op":"phraseGenerate"}"#;
    let frame = 0u8;
    CALLER.set(std::hint::black_box(&frame) as *const u8 as usize);
    unsafe {
        WATCH.store(true, Ordering::Relaxed);
        let buffer = sdk_alloc(request.len() as u32) as usize;
        assert_ne!(buffer, 0, "no input buffer");
        for (at, byte) in request.iter().enumerate() {
            core::ptr::write_volatile((buffer + at) as *mut u8, *byte);
        }
        let result = sdk_call();
        let (pointer, size) = ((result >> 32) as usize, (result & 0xffff_ffff) as usize);
        assert!(size > HEAD + TAIL, "no phrase in the answer");
        let length = size - HEAD - TAIL;
        assert!(length <= 512, "a phrase of {length} bytes");
        let mut masked = [0u8; 512];
        for (at, byte) in masked.iter_mut().take(length).enumerate() {
            *byte = read(pointer + HEAD + at) ^ MASK[at % MASK.len()];
        }
        sdk_clear();
        sdk_wipe_stack();
        WATCH.store(false, Ordering::Relaxed);
        Learnt { masked, length }
    }
}

#[test]
fn a_generated_phrase_leaves_no_copy_in_memory_once_the_buffers_are_cleared() {
    // The calls the Go package's test makes before it asks for a phrase: a chain, a key made and
    // released, then thirty-two keys made and released in the reverse order. The heap has been used
    // and freed, and the blocks the answer grew out of are not reused by what follows.
    let _chain = chain();
    release(from_seed(&Generated(49)));
    let seeds: Vec<Generated> = (50..82).map(Generated).collect();
    let keys: Vec<u64> = seeds.iter().map(|seed| from_seed(seed)).collect();
    for key in keys.iter().rev() {
        release(*key);
    }
    let phrase = generated_phrase();
    assert!(phrase.len() > 100, "no phrase was read from the answer");
    assert_eq!(
        LEFT.load(Ordering::Relaxed),
        0,
        "a block that held the answer was freed without being wiped"
    );
    let copies = find(&phrase, Form::Raw);
    assert!(
        copies.is_empty(),
        "the generated phrase remains after the buffers are cleared: {copies:?}"
    );
}

/// What the derivation from a phrase handles on the way to the account's seed (the seed apart),
/// by name. A table of its own, as the allocator reads it while it frees a block.
static SECRETS: [(&str, Masked); 14] = [
    ("phrase", Masked(&PHRASE)),
    ("passphrase", Masked(&PASSPHRASE)),
    ("bip39 seed", Masked(&SEED64)),
    ("master key", Masked(&NODE0_KEY)),
    ("master chain code", Masked(&NODE0_CHAIN_CODE)),
    ("purpose key", Masked(&NODE1_KEY)),
    ("purpose chain code", Masked(&NODE1_CHAIN_CODE)),
    ("coin key", Masked(&NODE2_KEY)),
    ("coin chain code", Masked(&NODE2_CHAIN_CODE)),
    ("account level key", Masked(&NODE3_KEY)),
    ("account level chain code", Masked(&NODE3_CHAIN_CODE)),
    ("change level key", Masked(&NODE4_KEY)),
    ("change level chain code", Masked(&NODE4_CHAIN_CODE)),
    ("account chain code", Masked(&NODE5_CHAIN_CODE)),
];

/// Text that is held as it is: a passphrase of no value of its own, used to see what a long one
/// is normalized to.
struct Plain(&'static [u8]);

impl Source for Plain {
    fn len(&self) -> usize {
        self.0.len()
    }
    fn byte(&self, at: usize) -> u8 {
        self.0[at]
    }
}

/// The account at index 1 of the phrase, with the passphrase `passphrase`. In bytes form the phrase
/// and the passphrase are sent as hex (`phraseHex`, `passphraseHex`); in text form as JSON text, for
/// hosts that cannot.
fn phrase_account_with(bytes_form: bool, passphrase: &dyn Source) -> u64 {
    let phrase = Masked(&PHRASE);
    let profile = r#""profile":{"id":"id-devnet","backend":"iceroot","api":{"relays":[]},"chain":{},"keyScheme":"slip10-mldsa65","coinType":1},"hrp":"tice","account":0,"index":1"#;
    let head = format!(r#"{{"op":"idKeyPhrase",{profile},"#);
    let mut parts = vec![Part::Text(&head)];
    if bytes_form {
        parts.push(Part::Text(r#""phraseHex":""#));
        parts.push(Part::Secret(&phrase, Form::Hex));
        parts.push(Part::Text(r#"","passphraseHex":""#));
        parts.push(Part::Secret(passphrase, Form::Hex));
    } else {
        parts.push(Part::Text(r#""phrase":""#));
        parts.push(Part::Secret(&phrase, Form::Raw));
        parts.push(Part::Text(r#"","passphrase":""#));
        parts.push(Part::Secret(passphrase, Form::Raw));
    }
    parts.push(Part::Text(r#""}"#));
    handle(&call(&parts))
}

fn phrase_account(bytes_form: bool) -> u64 {
    phrase_account_with(bytes_form, &Masked(&PASSPHRASE))
}

fn account_made_from_a_phrase_leaves_no_copy(bytes_form: bool) {
    let seed = Masked(&NODE5_KEY);
    watch_start();
    DERIVATION.store(true, Ordering::Relaxed);
    let key = phrase_account(bytes_form);
    // The live key holds its seed and none of what the derivation went through.
    assert!(
        !find(&seed, Form::Raw).is_empty(),
        "the live key's seed was not found"
    );
    for (name, secret) in &SECRETS {
        let left = copies(secret);
        assert!(
            left.is_empty(),
            "{name} remains while the key is live: {left}"
        );
    }
    release(key);
    let left = copies(&seed);
    assert!(
        left.is_empty(),
        "the account seed after the key is released: {left}"
    );
    let freed = unwatch();
    assert!(freed.is_empty(), "{freed}");
}

#[test]
fn an_account_made_from_phrase_bytes_leaves_no_copy_of_the_derivation() {
    account_made_from_a_phrase_leaves_no_copy(true);
}

#[test]
fn an_account_made_from_phrase_text_leaves_no_copy_of_the_derivation() {
    account_made_from_a_phrase_leaves_no_copy(false);
}

/// Three of the Arabic ligature U+FDFA (3 bytes each), a Hangul syllable and an accented letter:
/// the passphrase is normalized to many times its length (99 bytes from the ligatures), so the
/// buffer the salt is written into grows more than once, and so does the normalized phrase's.
#[test]
fn a_passphrase_that_normalizes_to_far_more_text_leaves_no_copy() {
    const PASSPHRASE_LONG: &str = "\u{fdfa}\u{fdfa}\u{fdfa}\u{d55c}\u{e9}";
    let passphrase = Plain(PASSPHRASE_LONG.as_bytes());
    watch_start();
    ARABIC.store(true, Ordering::Relaxed);
    let key = phrase_account_with(true, &passphrase);
    release(key);
    let freed = unwatch();
    assert!(freed.is_empty(), "{freed}");
}

/// What `sdk_wipe_stack` overwrites below the caller: the frame of that function.
const WIPED: usize = 64 * 1024;
/// Room for the frame of the caller itself, which is not part of the check.
const SLACK: usize = 4096;
/// How far below the wiped range the stack is checked.
const CHECKED: usize = 400_000;
const PAINT: u8 = 0xa5;

/// Fills the stack below the caller with a pattern, so that what a later call writes there can be
/// told from what it never reached.
#[inline(never)]
fn paint_stack() {
    let mut area = [PAINT; 480_000];
    std::hint::black_box(&mut area);
}

/// How far below the range `sdk_wipe_stack` clears (counted from the frame of the last call) each
/// byte lies that is neither the pattern nor zero.
fn dirty_stack() -> Vec<usize> {
    let base = CALLER.get() - WIPED - SLACK;
    (0..CHECKED)
        .filter(|depth| !matches!(read(base - depth), PAINT | 0))
        .collect()
}

/// What the stack wipe itself writes below the range it clears (its own small frame), which no call
/// of the module has to account for: a call that does nothing, and the wipe after it.
fn wipe_artifacts() -> Vec<usize> {
    paint_stack();
    let answer = call(&[Part::Text(r#"{"op":"transportLimits"}"#)]);
    assert!(answer["result"].is_object(), "{answer}");
    let artifacts = dirty_stack();
    // Whatever is left out of the stack checks is small: the wipe's own frame. A larger set would
    // be a residue hidden by the exclusion.
    assert!(
        artifacts.len() <= 256,
        "the stack wipe itself leaves {} bytes",
        artifacts.len()
    );
    artifacts
}

/// What the stack below the range `sdk_wipe_stack` clears holds, apart from `artifacts`, bytes that
/// are neither the pattern nor zero: bytes a call wrote and nothing cleared. Empty when there are
/// none.
fn stack_residue(artifacts: &[usize]) -> String {
    let dirty: Vec<usize> = dirty_stack()
        .into_iter()
        .filter(|depth| !artifacts.contains(depth))
        .collect();
    match (dirty.iter().min(), dirty.iter().max()) {
        (Some(first), Some(last)) => format!(
            "{} bytes written by the calls and not cleared, between {} and {} bytes below the range the stack wipe clears",
            dirty.len(),
            first,
            last
        ),
        _ => String::new(),
    }
}

fn chain() -> u64 {
    let load = r#"{"op":"idChainLoad","profile":{"id":"id-devnet","backend":"iceroot","api":{"relays":[]},"chain":{"networkByte":0},"keyScheme":"slip10-mldsa65","coinType":1},"network":{"name":"iceroot-devnet","chainId":27668,"hrp":"tice","genesisHash":"5c97bf2648551e10290801149f85a3fdd5c874d9dc2b1522e834152fb2e6b0f5","epoch":"2026-01-01T00:00:00Z","token":{"symbol":"ROOT","decimals":18},"slip44":1}}"#;
    handle(&call(&[Part::Text(load)]))
}

#[test]
fn making_a_key_from_a_seed_leaves_nothing_on_the_stack_beyond_the_wiped_range() {
    let artifacts = wipe_artifacts();
    paint_stack();
    let key = from_seed(&Generated(40));
    release(key);
    let residue = stack_residue(&artifacts);
    assert!(residue.is_empty(), "{residue}");
}

#[test]
fn making_a_key_from_a_phrase_leaves_nothing_on_the_stack_beyond_the_wiped_range() {
    let artifacts = wipe_artifacts();
    paint_stack();
    let key = phrase_account(true);
    release(key);
    let residue = stack_residue(&artifacts);
    assert!(residue.is_empty(), "{residue}");
}

#[test]
fn signing_leaves_nothing_on_the_stack_beyond_the_wiped_range() {
    let artifacts = wipe_artifacts();
    let chain = chain();
    let key = from_seed(&Generated(41));
    paint_stack();
    let request =
        format!(r#"{{"op":"idSignMessage","key":{key},"chain":{chain},"message":"68656c6c6f"}}"#);
    let signed = call(&[Part::Text(&request)]);
    assert_eq!(signed["result"]["algorithm"], "ml-dsa-65", "{signed}");
    let residue = stack_residue(&artifacts);
    release(key);
    assert!(residue.is_empty(), "{residue}");
}

/// What a keystore of the phrase holds or is opened with, by name. The allocator reads the table
/// while it frees a block.
static KEYSTORE_SECRETS: [(&str, Masked); 3] = [
    ("phrase entropy", Masked(&ENTROPY)),
    ("keystore password", Masked(&KEYSTORE_PASSWORD)),
    ("other password", Masked(&OTHER_PASSWORD)),
];

const PARAMS: &str = r#""params":{"memoryKib":19456,"iterations":2,"parallelism":1}"#;
const PROFILE: &str = r#""profile":{"id":"id-devnet","backend":"iceroot","api":{"relays":[]},"chain":{},"keyScheme":"slip10-mldsa65","coinType":1}"#;

/// A keystore of the phrase under the keystore password, as the writer makes it, in hex.
fn keystore_of_the_phrase() -> String {
    let (phrase, password) = (Masked(&PHRASE), Masked(&KEYSTORE_PASSWORD));
    let head = format!(r#"{{"op":"keystoreEncrypt",{PARAMS},"phrase":""#);
    let answer = call(&[
        Part::Text(&head),
        Part::Secret(&phrase, Form::Hex),
        Part::Text(r#"","password":""#),
        Part::Secret(&password, Form::Hex),
        Part::Text(r#""}"#),
    ]);
    answer["result"]
        .as_str()
        .unwrap_or_else(|| panic!("no keystore: {answer}"))
        .to_owned()
}

/// Opens the keystore to the account at index 1 with the BIP39 passphrase, as `idKeyKeystore`
/// takes the secrets: the password and the passphrase as hex. Before the module reads the
/// request it looks for both in the input buffer, which shows that the search can see them.
fn keystore_account(stored: &str, password: &dyn Source) -> Value {
    let passphrase = Masked(&PASSPHRASE);
    let head = format!(
        r#"{{"op":"idKeyKeystore",{PROFILE},"hrp":"tice","account":0,"index":1,"keystore":"{stored}","password":""#
    );
    call_looking(
        &[
            Part::Text(&head),
            Part::Secret(password, Form::Hex),
            Part::Text(r#"","passphraseHex":""#),
            Part::Secret(&passphrase, Form::Hex),
            Part::Text(r#""}"#),
        ],
        &|| {
            assert!(
                !find(password, Form::Hex).is_empty(),
                "the password was not found in the request"
            );
            assert!(
                !find(&passphrase, Form::Hex).is_empty(),
                "the passphrase was not found in the request"
            );
        },
    )
}

#[test]
fn an_account_opened_from_a_keystore_leaves_no_copy_of_the_phrase_its_entropy_or_the_password() {
    let seed = Masked(&NODE5_KEY);
    let stored = keystore_of_the_phrase();
    // Making the keystore leaves nothing either, so that what follows is the opening's own.
    for (name, secret) in [
        ("phrase", &SECRETS[0].1),
        ("entropy", &KEYSTORE_SECRETS[0].1),
        ("password", &KEYSTORE_SECRETS[1].1),
    ] {
        let left = copies(secret);
        assert!(
            left.is_empty(),
            "the {name} remains after the keystore is made: {left}"
        );
    }
    watch_start();
    DERIVATION.store(true, Ordering::Relaxed);
    KEYSTORE.store(true, Ordering::Relaxed);
    let key = handle(&keystore_account(&stored, &Masked(&KEYSTORE_PASSWORD)));
    // The live key holds its seed and none of what the opening went through.
    assert!(
        !find(&seed, Form::Raw).is_empty(),
        "the live key's seed was not found"
    );
    for (name, secret) in SECRETS.iter().chain(KEYSTORE_SECRETS.iter()) {
        let left = copies(secret);
        assert!(
            left.is_empty(),
            "{name} remains while the key is live: {left}"
        );
    }
    release(key);
    let left = copies(&seed);
    assert!(
        left.is_empty(),
        "the account seed after the key is released: {left}"
    );
    let freed = unwatch();
    assert!(freed.is_empty(), "{freed}");
}

/// A password that does not open the keystore ends the call before the phrase, its entropy or any
/// step of the derivation is made, so what can be left behind is the password and the passphrase.
#[test]
fn a_keystore_opened_with_another_password_leaves_no_copy_of_it_and_no_key() {
    let stored = keystore_of_the_phrase();
    watch_start();
    DERIVATION.store(true, Ordering::Relaxed);
    KEYSTORE.store(true, Ordering::Relaxed);
    let refused = keystore_account(&stored, &Masked(&OTHER_PASSWORD));
    assert_eq!(
        refused["error"]["code"], "WrongPasswordOrCorrupt",
        "{refused}"
    );
    for (name, secret) in [
        ("other password", &KEYSTORE_SECRETS[2].1),
        ("passphrase", &SECRETS[1].1),
    ] {
        let left = copies(secret);
        assert!(
            left.is_empty(),
            "the {name} remains after the refusal: {left}"
        );
    }
    let freed = unwatch();
    assert!(freed.is_empty(), "{freed}");
    // No key was made: the seed of the account is nowhere.
    let left = copies(&Masked(&NODE5_KEY));
    assert!(left.is_empty(), "an account seed after the refusal: {left}");
}

#[test]
fn opening_a_keystore_leaves_nothing_on_the_stack_beyond_the_wiped_range() {
    let artifacts = wipe_artifacts();
    let stored = keystore_of_the_phrase();
    paint_stack();
    let key = handle(&keystore_account(&stored, &Masked(&KEYSTORE_PASSWORD)));
    release(key);
    let residue = stack_residue(&artifacts);
    assert!(residue.is_empty(), "{residue}");
}

#[test]
fn a_keystore_that_is_not_opened_leaves_nothing_on_the_stack_beyond_the_wiped_range() {
    let artifacts = wipe_artifacts();
    let stored = keystore_of_the_phrase();
    paint_stack();
    let refused = keystore_account(&stored, &Masked(&OTHER_PASSWORD));
    assert_eq!(
        refused["error"]["code"], "WrongPasswordOrCorrupt",
        "{refused}"
    );
    let residue = stack_residue(&artifacts);
    assert!(residue.is_empty(), "{residue}");
}
