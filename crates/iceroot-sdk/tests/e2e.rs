//! The reduced native run of the end-to-end test of the IceRoot SDK.
//!
//! The full scenario (cases 1 to 16 of the SDK's end-to-end plan) runs in Node and in Chromium from
//! the TypeScript repository. This is the native part of it:
//!
//! - case 1, connect to the relay pinned to the chain, and refuse a relay pinned to another one;
//! - case 2, the fixture phrase derives the accounts of the development seed fixture, and the
//!   funding account holds ROOT on the chain;
//! - case 3, a new 24-word account is funded by a transfer built and signed here, and balances and
//!   nonces move exactly;
//! - case 14, the sign-in messages and message signatures that the TypeScript runs left in the
//!   artifacts directory verify here, with Heartwood Core's verifier, and the plain message path
//!   refuses sign-in text;
//! - case 16, the artifacts of each TypeScript run were read.
//!
//! Every step records PASS, FAIL or NOT RUN (with its reason) in `results-rust.json` of the
//! artifacts directory, in the form of the TypeScript runs' results. Without a chain (the dry run)
//! the steps that need one are NOT RUN with the reason `chain`.
//!
//! It runs only with the `e2e` feature, driven by the TypeScript repository's `make sdk-3b-e2e`,
//! which sets the environment:
//!
//! ```sh
//! ICEROOT_E2E_MODE=dry ICEROOT_E2E_ARTIFACTS=<directory> \
//!     cargo test -p iceroot-sdk --features e2e --test e2e -- --nocapture
//! ```
//!
//! Without `ICEROOT_E2E_MODE` the test is a dry run into a temporary directory, with the fixture
//! phrase of the vector copy. A live run (`ICEROOT_E2E_MODE=live`) also needs `ICEROOT_E2E_RELAY`,
//! `ICEROOT_E2E_CHAIN_ID` and `ICEROOT_E2E_GENESIS_HASH`;
//! `ICEROOT_E2E_FUNDER_RUST` (the address index of the funding account, default 0),
//! `ICEROOT_E2E_TX_TIMEOUT_SECONDS`, `ICEROOT_E2E_POLL_MS` and `ICEROOT_E2E_MAX_HEIGHT` are optional;
//! `ICEROOT_E2E_MAX_HEIGHT` may lower the bound of the short run (107) and raises it only with
//! `ICEROOT_E2E_ROUNDS_EXCEPTION`. `ICEROOT_E2E_RUN_ID` is set by the TypeScript repository's run: the
//! results carry it, and only the `typescript-*.json` files that carry it are verified.
//! The test fails when a step failed; the verdict on the whole run is the TypeScript repository's
//! `test/e2e/summary.mjs`.

#![cfg(feature = "e2e")]
// Tests may panic: that is how they fail.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;
use std::fmt::Display;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use iceroot_sdk::Profile;
use iceroot_sdk::api::v2::{ChainPin, Submission, Unchecked};
use iceroot_sdk::api::{HttpClient, Relay};
use iceroot_sdk::phrase::Mnemonic;
use iceroot_sdk::profile::Hrp;
use iceroot_sdk::profile::IdDevnetOptions;
use iceroot_sdk::signin::SignInExpected;
use iceroot_sdk_id::wire::{AnyPublicKey, AnySignature, SchemeId};
use iceroot_sdk_id::{
    FeeSchedule, IdAccount, IdAddress, IdBuilder, IdChain, message, relay, signin,
};
use serde_json::{Value, json};

/// One ROOT in base units: 18 decimals.
const ROOT: u128 = 1_000_000_000_000_000_000;

/// How a step ended when it did not pass.
enum Outcome {
    /// It ran and something did not hold.
    Fail(String),
    /// It did not run: the reason (`chain`, `dependency`, `bound`, `not set`) and the words for it.
    Skip(&'static str, String),
}

fn fail<E: Display>(error: E) -> Outcome {
    Outcome::Fail(error.to_string())
}

fn check(condition: bool, what: impl Display) -> Result<(), Outcome> {
    if condition {
        Ok(())
    } else {
        Err(Outcome::Fail(what.to_string()))
    }
}

fn equal<T: PartialEq + Display>(actual: T, wanted: T, what: &str) -> Result<(), Outcome> {
    check(
        actual == wanted,
        format!("{what}: {actual} is not {wanted}"),
    )
}

/// How far a balance fell between two snapshots; a balance that rose instead (another party's
/// deposit on the live chain) is a failed case, not an underflow.
fn fall(before: u128, after: u128, what: &str) -> Result<u128, Outcome> {
    before
        .checked_sub(after)
        .ok_or_else(|| Outcome::Fail(format!("{what} rose from {before} to {after}")))
}

/// How far a balance rose between two snapshots; a balance that fell instead is a failed case.
fn rise(before: u128, after: u128, what: &str) -> Result<u128, Outcome> {
    after
        .checked_sub(before)
        .ok_or_else(|| Outcome::Fail(format!("{what} fell from {before} to {after}")))
}

type Step = Result<String, Outcome>;

/// The steps of each case, as the TypeScript runs record theirs.
struct Report {
    cases: BTreeMap<u32, Vec<Value>>,
    flags: Vec<&'static str>,
    live: bool,
    /// The id of the run that started this test; every file it writes carries it.
    run_id: Option<String>,
    failed: usize,
    tips: Vec<Value>,
}

impl Report {
    fn new(live: bool, run_id: Option<String>) -> Report {
        Report {
            cases: BTreeMap::new(),
            flags: Vec::new(),
            live,
            run_id,
            failed: 0,
            tips: Vec::new(),
        }
    }

    fn has(&self, flags: &[&str]) -> bool {
        flags.iter().all(|flag| self.flags.contains(flag))
    }

    /// Records a step that needs no chain.
    fn record(&mut self, case: u32, name: &str, result: Step) {
        let started = Instant::now();
        let (status, detail, reason) = match result {
            Ok(detail) => ("PASS", detail, None),
            Err(Outcome::Fail(detail)) => {
                self.failed += 1;
                ("FAIL", detail, None)
            }
            Err(Outcome::Skip(reason, detail)) => ("NOT RUN", detail, Some(reason)),
        };
        println!("[rust] case {case}: {status} {name} ({detail})");
        let mut step = json!({
            "name": name,
            "status": status,
            "detail": detail,
            "ms": u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        });
        if let Some(reason) = reason {
            step["reason"] = json!(reason);
        }
        self.cases.entry(case).or_default().push(step);
    }

    /// Records a step in the dry run as NOT RUN (`chain`), or runs it in a live one. `needs` are
    /// flags that earlier steps set; `provides` is the flag this step sets when it passes.
    async fn chain_step<F, Fut>(
        &mut self,
        case: u32,
        name: &str,
        needs: &[&str],
        provides: Option<&'static str>,
        run: F,
    ) where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Step>,
    {
        let result = if !self.live {
            Err(Outcome::Skip(
                "chain",
                "needs the chain; the dry run has none".to_owned(),
            ))
        } else if !self.has(needs) {
            Err(Outcome::Skip(
                "dependency",
                format!("an earlier step did not pass: {}", needs.join(", ")),
            ))
        } else {
            run().await
        };
        let passed = result.is_ok();
        self.record(case, name, result);
        if passed && let Some(flag) = provides {
            self.flags.push(flag);
        }
    }

    fn write(&self, directory: &Path) {
        let mut cases = serde_json::Map::new();
        let mut counts = (0, 0, 0);
        for (number, steps) in &self.cases {
            let failed = steps.iter().any(|s| s["status"] == "FAIL");
            let skipped = steps.iter().any(|s| s["status"] == "NOT RUN");
            let status = if failed {
                counts.1 += 1;
                "FAIL"
            } else if skipped || steps.is_empty() {
                counts.2 += 1;
                "NOT RUN"
            } else {
                counts.0 += 1;
                "PASS"
            };
            cases.insert(
                number.to_string(),
                json!({
                    "title": format!("case {number}"),
                    "steps": steps,
                    "status": status,
                    "ran": steps.iter().filter(|s| s["status"] != "NOT RUN").count(),
                }),
            );
        }
        let report = json!({
            "runner": "rust",
            "label": "rust",
            "runId": self.run_id,
            "mode": if self.live { "live" } else { "dry" },
            "cases": cases,
            "counts": { "PASS": counts.0, "FAIL": counts.1, "NOT RUN": counts.2 },
            "tips": self.tips,
        });
        std::fs::create_dir_all(directory).unwrap();
        std::fs::write(
            directory.join("results-rust.json"),
            format!("{}\n", serde_json::to_string_pretty(&report).unwrap()),
        )
        .unwrap();
    }
}

/// The ROOT balance of `address` at the relay's tip.
async fn balance_of(
    client: &HttpClient,
    checked: &iceroot_sdk::api::CheckedRelay,
    address: &str,
) -> Result<u128, Outcome> {
    client
        .send_v2(checked, |api| {
            api.account_balance(address, None, &[]).unwrap()
        })
        .await
        .map(|answer| answer.balances[0].value.non_negative().unwrap_or(0))
        .map_err(fail)
}

fn var(name: &str) -> Option<String> {
    std::env::var(format!("ICEROOT_E2E_{name}"))
        .ok()
        .filter(|value| !value.is_empty())
}

/// The last height a run may see: the bound of two rounds of 53 blocks from the genesis.
const BOUND_HEIGHT: u64 = 1 + 2 * 53;

/// The last height from `ICEROOT_E2E_MAX_HEIGHT`: it may lower the bound, and raise it only when the
/// run names its exception (`ICEROOT_E2E_ROUNDS_EXCEPTION`), as the TypeScript side checks too.
fn bound_from(max_height: Option<&str>, exception: Option<&str>) -> Result<u64, String> {
    let Some(text) = max_height else {
        return Ok(BOUND_HEIGHT);
    };
    let height: u64 = text
        .parse()
        .map_err(|_| format!("ICEROOT_E2E_MAX_HEIGHT is a whole number, not {text:?}"))?;
    if height > BOUND_HEIGHT && exception.is_none_or(|name| name.trim().is_empty()) {
        return Err(format!(
            "ICEROOT_E2E_MAX_HEIGHT {height} is above the bound of the short run ({BOUND_HEIGHT}); \
             a larger bound needs a named exception in ICEROOT_E2E_ROUNDS_EXCEPTION"
        ));
    }
    Ok(height)
}

/// Whether a TypeScript artifact belongs to the run `run_id`. A test started by hand has no run id and
/// reads every artifact it finds; a run reads only its own.
fn belongs_to_run(artifact: &Value, run_id: Option<&str>) -> bool {
    run_id.is_none_or(|id| artifact["runId"].as_str() == Some(id))
}

fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn bytes_of(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn seeds_fixture() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors/heartwood/id/devnet-fixtures/devnet-seeds.json");
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn text_of<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key]
        .as_str()
        .unwrap_or_else(|| panic!("{key} is text"))
}

/// The network description of a devnet from its identity and the fixture's constants.
fn network_json(name: &str, chain_id: u64, hrp: &str, genesis: &str, epoch: &str) -> String {
    json!({
        "name": name,
        "chainId": chain_id,
        "hrp": hrp,
        "genesisHash": genesis,
        "epoch": epoch,
        "token": { "symbol": "ROOT", "decimals": 18 },
        "slip44": 1,
    })
    .to_string()
}

fn id_profile(chain_id: &str, genesis: &str, relays: Vec<String>) -> Profile {
    Profile::id_devnet(IdDevnetOptions {
        relays,
        chain_id: Some(chain_id.to_owned()),
        genesis_hash: Some(genesis.to_owned()),
        ..IdDevnetOptions::default()
    })
    .unwrap()
}

#[tokio::test(flavor = "current_thread")]
async fn the_reduced_native_run() {
    // Started by a plain `cargo test --all-features` (no environment), this is a dry run into a
    // directory of its own: the steps that need no chain run, the others are recorded as not run.
    // A live run is asked for by name (ICEROOT_E2E_MODE=live) and needs its whole environment.
    let live = match var("MODE").as_deref() {
        Some("live") => true,
        None | Some("dry") => false,
        Some(other) => panic!("ICEROOT_E2E_MODE is live or dry, not {other:?}"),
    };
    let directory = var("ARTIFACTS").map_or_else(
        || std::env::temp_dir().join(format!("iceroot-e2e-rust-{}", std::process::id())),
        PathBuf::from,
    );
    let phrase_text = var("PHRASE").unwrap_or_else(|| {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../vectors/heartwood/id/devnet-fixtures/devnet-phrase.txt");
        std::fs::read_to_string(path).unwrap().trim().to_owned()
    });
    let chain_id = var("CHAIN_ID").unwrap_or_else(|| "27668".to_owned());
    let genesis = var("GENESIS_HASH").unwrap_or_else(|| {
        "745c690eeb2919b8eb82643a220ac49d880e8765d9bc134aa88ca69e0c7d30eb".to_owned()
    });
    let funder_index: u32 = var("FUNDER_RUST").map_or(0, |value| value.parse().unwrap());
    let timeout =
        Duration::from_secs(var("TX_TIMEOUT_SECONDS").map_or(120, |v| v.parse().unwrap()));
    let poll = Duration::from_millis(var("POLL_MS").map_or(2500, |v| v.parse().unwrap()));
    let max_height: u64 = bound_from(
        var("MAX_HEIGHT").as_deref(),
        var("ROUNDS_EXCEPTION").as_deref(),
    )
    .unwrap_or_else(|problem| panic!("{problem}"));

    let mut report = Report::new(live, var("RUN_ID"));
    let fixture_phrase = Mnemonic::parse(&phrase_text).unwrap();
    let relay_url = var("RELAY").unwrap_or_else(|| "http://127.0.0.1:1/api".to_owned());
    let profile = id_profile(&chain_id, &genesis, vec![relay_url.clone()]);

    // ---- case 1 ----

    report.record(
        1,
        "the profile pins the chain id and the genesis hash",
        (|| -> Step {
            let pin = relay::pin_of_profile(&profile).map_err(fail)?;
            equal(
                pin.genesis_hash()
                    .map(|hash| hex_of(&hash))
                    .unwrap_or_default(),
                genesis.clone(),
                "the pinned genesis hash",
            )?;
            Ok(format!("chain id {chain_id}"))
        })(),
    );

    let mut connection: Option<(HttpClient, iceroot_sdk::api::CheckedRelay)> = None;
    report
        .chain_step(
            1,
            "the relay is held to the pinned chain on first contact",
            &[],
            Some("relay"),
            || async {
                let relay_address = Relay::parse(&relay_url).map_err(fail)?;
                let client = HttpClient::new(vec![relay_address.clone()]).map_err(fail)?;
                let list = client.network_list_v2(&relay_address).await.map_err(fail)?;
                let name = list
                    .network_identifiers
                    .first()
                    .map(|network| network.network.clone())
                    .ok_or_else(|| Outcome::Fail("the relay lists no network".to_owned()))?;
                let pin = relay::pin_of_profile(&profile).map_err(fail)?;
                let unchecked = Unchecked::new(pin, &name).map_err(fail)?;
                let checked = client
                    .connect_v2(&relay_address, &unchecked)
                    .await
                    .map_err(fail)?;
                let status = client
                    .send_v2(&checked, |api| api.status())
                    .await
                    .map_err(fail)?;
                connection = Some((client, checked));
                Ok(format!(
                    "network {name}, tip {}",
                    status.current_block_identifier.index
                ))
            },
        )
        .await;

    report
        .chain_step(
            1,
            "a relay pinned to another genesis is refused (WrongChain)",
            &["relay"],
            None,
            || async {
                let relay_address = Relay::parse(&relay_url).map_err(fail)?;
                let client = HttpClient::new(vec![relay_address.clone()]).map_err(fail)?;
                let other = ChainPin::new(
                    var("CHAIN_ID").map(|id| id.parse().unwrap()),
                    Some([0x5a; 32]),
                )
                .map_err(fail)?;
                let (_, checked) = connection.as_ref().unwrap();
                let unchecked = Unchecked::new(other, checked.api().network()).map_err(fail)?;
                let refused = client.connect_v2(&relay_address, &unchecked).await;
                match refused {
                    Err(error) => equal(error.code(), "WrongChain", "the code of the refusal"),
                    Ok(_) => Err(Outcome::Fail(
                        "a relay of another genesis was accepted".to_owned(),
                    )),
                }?;
                Ok(String::new())
            },
        )
        .await;

    // ---- case 2 ----

    let chain_for = |name: &str, hrp: &str, epoch: &str| -> IdChain {
        let local = Profile::id_devnet(IdDevnetOptions::default()).unwrap();
        IdChain::load(
            &local,
            &network_json(name, chain_id.parse().unwrap(), hrp, &genesis, epoch),
        )
        .unwrap()
    };
    let recorded_chain = chain_for("iceroot-devnet", "tice", "2026-01-01T00:00:00Z");

    report.record(
        2,
        "the fixture phrase derives the three funded accounts of the seed fixture",
        (|| -> Step {
            let seeds = seeds_fixture();
            let accounts = seeds["accounts"].as_array().unwrap();
            equal(accounts.len(), 3, "accounts in the fixture")?;
            for entry in accounts {
                let index = u32::try_from(entry["index"].as_u64().unwrap()).unwrap();
                let account = IdAccount::from_phrase(
                    &profile,
                    &fixture_phrase,
                    &iceroot_sdk::keys::AccountOptions {
                        account: 0,
                        index,
                        passphrase: "",
                    },
                )
                .map_err(fail)?;
                let from_seed =
                    iceroot_sdk_id::MlDsaKey::from_seed_bytes(&bytes_of(text_of(entry, "seed")))
                        .map_err(fail)?;
                equal(
                    hex_of(account.key().public_key().as_bytes()),
                    hex_of(from_seed.public_key().as_bytes()),
                    text_of(entry, "label"),
                )?;
            }
            Ok("3 accounts, equal to the seeds the fixture lists".to_owned())
        })(),
    );

    let account_at = |index: u32| -> IdAccount {
        IdAccount::from_phrase(
            &profile,
            &fixture_phrase,
            &iceroot_sdk::keys::AccountOptions {
                account: 0,
                index,
                passphrase: "",
            },
        )
        .unwrap()
    };
    let funder = account_at(funder_index);

    report
        .chain_step(
            2,
            "the funding account holds ROOT on the chain",
            &["relay"],
            Some("funded"),
            || async {
                let (client, checked) = connection.as_ref().unwrap();
                let address = funder.address_text(Hrp::Tice);
                let held = balance_of(client, checked, &address).await?;
                check(
                    held >= 1000 * ROOT,
                    format!("the account holds {held} base units, fewer than 1,000 ROOT"),
                )?;
                Ok(format!("{} ROOT", held / ROOT))
            },
        )
        .await;

    // ---- case 3 ----

    let new_phrase = Mnemonic::generate().unwrap();
    report.record(
        3,
        "a new 24-word account, and a transfer built at the fee floor and read back",
        (|| -> Step {
            equal(new_phrase.word_count(), 24, "words in a new phrase")?;
            let alice = IdAccount::from_phrase(
                &profile,
                &new_phrase,
                &iceroot_sdk::keys::AccountOptions::default(),
            )
            .map_err(fail)?;
            let bob = IdAccount::from_phrase(
                &profile,
                &new_phrase,
                &iceroot_sdk::keys::AccountOptions {
                    index: 1,
                    ..iceroot_sdk::keys::AccountOptions::default()
                },
            )
            .map_err(fail)?;
            check(
                alice.address() != bob.address(),
                "two indexes give two addresses",
            )?;
            let builder = IdBuilder::new(
                &recorded_chain,
                FeeSchedule::first_milestone(),
                alice.address(),
                1,
            )
            .map_err(fail)?
            .with_memo("e2e rust")
            .map_err(fail)?;
            let draft = builder
                .transfer(&[(
                    bob.address(),
                    iceroot_sdk::amount::Amount::from_base_units(3 * ROOT),
                )])
                .map_err(fail)?;
            equal(
                draft.fee(),
                draft.fee_floor(),
                "the draft's fee and the fee floor",
            )?;
            let signed = draft.sign(&[(0, alice.key())]).map_err(fail)?;
            equal(
                signed.id_hex(),
                draft.id().to_string(),
                "the id of the signed transaction",
            )?;
            equal(signed.signature_count(), 1, "signatures")?;
            Ok(format!("{} bytes", signed.len()))
        })(),
    );

    let alice_account = IdAccount::from_phrase(
        &profile,
        &new_phrase,
        &iceroot_sdk::keys::AccountOptions::default(),
    )
    .unwrap();
    report
        .chain_step(
            3,
            "the funder pays the new account 2,000 ROOT; balances and nonces move exactly",
            &["funded"],
            None,
            || async {
                let (client, checked) = connection.as_ref().unwrap();
                let config = client
                    .send_v2(checked, |api| api.configuration())
                    .await
                    .map_err(fail)?;
                let chain = IdChain::load(
                    &Profile::id_devnet(IdDevnetOptions::default()).unwrap(),
                    &network_json(
                        &config.network,
                        config.chain_id,
                        &config.hrp,
                        &genesis,
                        &config.epoch,
                    ),
                )
                .map_err(fail)?;
                let funder_text = funder.address_text(Hrp::Tice);
                let alice_text = alice_account.address_text(Hrp::Tice);
                let before = (
                    balance_of(client, checked, &funder_text).await?,
                    balance_of(client, checked, &alice_text).await?,
                );
                let details = client
                    .send_v2(checked, |api| {
                        api.account_details(&funder_text, false).unwrap()
                    })
                    .await
                    .map_err(fail)?;
                let fees = client
                    .send_v2(checked, |api| api.fees(&[]).unwrap())
                    .await
                    .map_err(fail)?;
                let schedule = relay::fee_schedule_for_next_block(&fees).map_err(fail)?;
                let nonce = details.mempool_nonce + 1;
                let amount = 2000 * ROOT;
                let draft = IdBuilder::new(&chain, schedule, funder.address(), nonce)
                    .map_err(fail)?
                    .transfer(&[(
                        alice_account.address(),
                        iceroot_sdk::amount::Amount::from_base_units(amount),
                    )])
                    .map_err(fail)?;
                equal(
                    draft.fee(),
                    draft.fee_floor(),
                    "the draft's fee and the fee floor",
                )?;
                let signed = draft.sign(&[(0, funder.key())]).map_err(fail)?;
                let submitted = client
                    .send_v2(checked, |api| {
                        api.submit(&[Submission::signed(signed.bytes()).unwrap()])
                            .unwrap()
                    })
                    .await
                    .map_err(fail)?;
                check(
                    submitted.any_accepted(),
                    format!("the node refused the transfer: {:?}", submitted.invalid),
                )?;
                let deadline = Instant::now() + timeout;
                loop {
                    let now = client
                        .send_v2(checked, |api| {
                            api.account_details(&funder_text, false).unwrap()
                        })
                        .await
                        .map_err(fail)?;
                    if now.nonce >= nonce {
                        break;
                    }
                    let tip = client
                        .send_v2(checked, |api| api.status())
                        .await
                        .map_err(fail)?;
                    if tip.current_block_identifier.index >= max_height {
                        return Err(Outcome::Skip(
                            "bound",
                            format!(
                                "the chain is at height {}, the last is {max_height}",
                                tip.current_block_identifier.index
                            ),
                        ));
                    }
                    check(
                        Instant::now() < deadline,
                        "timed out waiting for the transfer's block",
                    )?;
                    tokio::time::sleep(poll).await;
                }
                let after = (
                    balance_of(client, checked, &funder_text).await?,
                    balance_of(client, checked, &alice_text).await?,
                );
                let fee = draft.fee().base_units();
                equal(
                    fall(before.0, after.0, "the funder's balance")?,
                    amount + fee,
                    "the funder's balance moved by",
                )?;
                equal(
                    rise(before.1, after.1, "the new account's balance")?,
                    amount,
                    "the new account's balance moved by",
                )?;
                Ok(format!("fee {fee} base units"))
            },
        )
        .await;

    // ---- cases 14 and 16: what the TypeScript runs signed ----

    let mut artifacts: Vec<PathBuf> = std::fs::read_dir(&directory)
        .map(|entries| {
            entries
                .filter_map(|entry| entry.ok().map(|entry| entry.path()))
                .filter(|path| {
                    path.file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| {
                            name.starts_with("typescript-") && name.ends_with(".json")
                        })
                })
                .collect()
        })
        .unwrap_or_default();
    artifacts.sort();
    // Only the artifacts of this run: a file an earlier run left is not verified here. A file that
    // cannot be read as JSON stays in, so that the step below fails on it.
    let found = artifacts.len();
    let run_id = var("RUN_ID");
    artifacts.retain(|path| {
        std::fs::read(path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .is_none_or(|artifact| belongs_to_run(&artifact, run_id.as_deref()))
    });
    let foreign = found - artifacts.len();
    if artifacts.is_empty() {
        report.record(
            16,
            "native Rust verified the artifacts of the TypeScript runs",
            Err(Outcome::Skip(
                "not set",
                format!(
                    "no typescript-*.json of this run in {}: the TypeScript runs left nothing ({foreign} of {found} files belong to another run)",
                    directory.display()
                ),
            )),
        );
    }
    for path in &artifacts {
        let label = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .map_or(String::new(), |stem| {
                stem.trim_start_matches("typescript-").to_owned()
            });
        let result = (|| -> Step {
            let artifact: Value =
                serde_json::from_slice(&std::fs::read(path).map_err(fail)?).map_err(fail)?;
            let network = &artifact["network"];
            let local = Profile::id_devnet(IdDevnetOptions::default()).unwrap();
            let chain = IdChain::load(&local, &network.to_string()).map_err(fail)?;
            let sign_in = &artifact["signIn"];
            let signature = &sign_in["signature"];
            let public_hex = text_of(signature, "publicKey");
            let public =
                AnyPublicKey::from_bytes(SchemeId::MlDsa65, &bytes_of(public_hex)).map_err(fail)?;
            let address = IdAddress::from_public_key(&public).to_text(chain.hrp());
            let message_text = text_of(sign_in, "message");
            let challenge = signin::verify(
                &chain,
                message_text,
                &SignInExpected {
                    origin: Some(text_of(sign_in, "origin")),
                    public_key: Some(public_hex),
                    address: Some(&address),
                },
                sign_in["nowMs"].as_i64().unwrap(),
                &AnySignature::from_bytes(
                    SchemeId::MlDsa65,
                    &bytes_of(text_of(signature, "signature")),
                )
                .map_err(fail)?,
            )
            .map_err(fail)?;
            check(
                !challenge.nonce.is_empty(),
                "the checked challenge has a nonce",
            )?;
            // The plain path never signs the sign-in text, here either, for the same account.
            let account = (0..3)
                .map(|index| {
                    IdAccount::from_phrase(
                        &profile,
                        &fixture_phrase,
                        &iceroot_sdk::keys::AccountOptions {
                            account: 0,
                            index,
                            passphrase: "",
                        },
                    )
                    .unwrap()
                })
                .find(|account| hex_of(account.key().public_key().as_bytes()) == public_hex)
                .ok_or_else(|| {
                    Outcome::Fail("the signer is none of the fixture's accounts".to_owned())
                })?;
            let refused = message::sign(&chain, account.key(), message_text.as_bytes());
            check(
                refused.is_err(),
                "the plain message path signed a sign-in message",
            )?;
            // The message signature of the run.
            let text = &artifact["message"];
            let message_signature = &text["signature"];
            let ok = message::verify(
                &chain,
                text_of(text, "text"),
                &AnyPublicKey::from_bytes(
                    SchemeId::MlDsa65,
                    &bytes_of(text_of(message_signature, "publicKey")),
                )
                .map_err(fail)?,
                &AnySignature::from_bytes(
                    SchemeId::MlDsa65,
                    &bytes_of(text_of(message_signature, "signature")),
                )
                .map_err(fail)?,
            );
            check(
                ok,
                "the message signature of the run does not verify natively",
            )?;
            // A valid signature does not verify on a chain with another chain id.
            let other = IdChain::load(
                &local,
                &network_json(
                    network["name"].as_str().unwrap(),
                    network["chainId"].as_u64().unwrap() + 1,
                    network["hrp"].as_str().unwrap(),
                    network["genesisHash"].as_str().unwrap(),
                    network["epoch"].as_str().unwrap(),
                ),
            )
            .map_err(fail)?;
            let elsewhere = message::verify(
                &other,
                text_of(text, "text"),
                &AnyPublicKey::from_bytes(
                    SchemeId::MlDsa65,
                    &bytes_of(text_of(message_signature, "publicKey")),
                )
                .map_err(fail)?,
                &AnySignature::from_bytes(
                    SchemeId::MlDsa65,
                    &bytes_of(text_of(message_signature, "signature")),
                )
                .map_err(fail)?,
            );
            check(!elsewhere, "a message signature verified on another chain")?;
            Ok(format!("sign-in nonce {}", challenge.nonce))
        })();
        let passed = result.is_ok();
        report.record(
            14,
            &format!("native Rust verified the sign-in of the {label} run"),
            result,
        );
        report.record(
            16,
            &format!("native Rust verified the artifacts of the {label} run"),
            if passed {
                Ok("sign-in and message signature".to_owned())
            } else {
                Err(Outcome::Fail("see case 14".to_owned()))
            },
        );
    }

    if live {
        // The last height the run saw, for the bound of the short chain.
        if let Some((client, checked)) = connection.as_ref()
            && let Ok(status) = client.send_v2(checked, |api| api.status()).await
        {
            report
                .tips
                .push(json!({ "at": "end", "height": status.current_block_identifier.index }));
        }
    }
    report.write(&directory);
    assert_eq!(
        report.failed, 0,
        "{} step(s) failed: see results-rust.json",
        report.failed
    );
}

#[test]
fn the_bound_of_the_short_run_is_lowered_never_raised_without_the_named_exception() {
    assert_eq!(bound_from(None, None), Ok(107));
    assert_eq!(bound_from(Some("60"), None), Ok(60));
    assert_eq!(bound_from(Some("107"), None), Ok(107));
    assert!(bound_from(Some("108"), None).is_err());
    assert!(bound_from(Some("100000"), Some("  ")).is_err());
    assert_eq!(bound_from(Some("266"), Some("a named exception")), Ok(266));
    assert!(bound_from(Some("many"), None).is_err());
}

#[test]
fn only_the_artifacts_of_the_run_are_read() {
    let ours = json!({ "runId": "run-1", "signIn": {} });
    let earlier = json!({ "runId": "run-0", "signIn": {} });
    let unmarked = json!({ "signIn": {} });
    assert!(belongs_to_run(&ours, Some("run-1")));
    assert!(!belongs_to_run(&earlier, Some("run-1")));
    assert!(!belongs_to_run(&unmarked, Some("run-1")));
    // A test started by hand has no run and reads what it finds.
    assert!(belongs_to_run(&unmarked, None));
    assert!(belongs_to_run(&earlier, None));
}

#[test]
fn a_balance_that_moved_the_wrong_way_fails_the_case_instead_of_underflowing() {
    assert!(matches!(fall(10, 4, "a"), Ok(6)));
    assert!(matches!(rise(4, 10, "a"), Ok(6)));
    assert!(
        matches!(fall(4, 10, "a"), Err(Outcome::Fail(words)) if words.contains("rose from 4 to 10"))
    );
    assert!(
        matches!(rise(10, 4, "a"), Err(Outcome::Fail(words)) if words.contains("fell from 10 to 4"))
    );
    assert!(matches!(fall(0, u128::MAX, "a"), Err(Outcome::Fail(_))));
}
