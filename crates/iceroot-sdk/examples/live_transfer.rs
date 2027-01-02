//! A live check of the ID chain flow on a development network: connect to a relay, make a
//! post-quantum (ML-DSA-65) account from a fresh recovery phrase, read its balance, then build,
//! sign and submit one valid transfer from a funded development key and wait until the new
//! account holds the amount.
//!
//! ```sh
//! ICEROOT_RELAY=https://api-devnet.iceroot.com/api \
//! ICEROOT_FUNDED_SEED=<64 hex digits, a development key> \
//! ICEROOT_FUNDED_ADDRESS=<its address, checked against the seed> \
//!     cargo run -p iceroot-sdk --features http --example live_transfer
//! ```
//!
//! Development keys only: the seed is read from the environment and never printed.

use std::time::Duration;

use iceroot_sdk::api::v2::{ChainPin, Currency, Submission, Unchecked};
use iceroot_sdk::api::{HttpClient, Relay};
use iceroot_sdk::phrase::Mnemonic;
use iceroot_sdk::profile::{IdDevnetOptions, Profile};
use iceroot_sdk_id::amount::parse_base_units;
use iceroot_sdk_id::relay::fee_schedule_for_next_block;
use iceroot_sdk_id::{IdAccount, IdBuilder, IdChain, MlDsaKey};
use serde_json::json;

fn setting(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("{name} is not set"))
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let relay_text = setting("ICEROOT_RELAY")?;
    let relay = Relay::parse(&relay_text)?;
    let client = HttpClient::new(vec![relay.clone()])?;

    // Connect: the first contact pins nothing; the relay's identity is read and kept.
    let network = client.network_list_v2(&relay).await?;
    let name = network
        .network_identifiers
        .first()
        .ok_or("the relay serves no network")?
        .network
        .clone();
    let unchecked = Unchecked::new(ChainPin::new(None, None)?, &name)?;
    let configuration = client.configuration_v2(&relay, &unchecked).await?;
    println!(
        "network {} chain {} genesis {}",
        configuration.network,
        configuration.chain_id,
        configuration.genesis_hash.to_hex()
    );
    let pin = ChainPin::new(
        Some(configuration.chain_id),
        Some(*configuration.genesis_hash.as_bytes()),
    )?;
    let checked = client
        .connect_v2(&relay, &Unchecked::new(pin, &name)?)
        .await?;

    // The chain, from the relay's own description of it.
    let profile = Profile::id_devnet(IdDevnetOptions {
        relays: vec![relay_text],
        ..IdDevnetOptions::default()
    })?;
    let description = json!({
        "name": configuration.network,
        "chainId": configuration.chain_id,
        "hrp": configuration.hrp,
        "genesisHash": configuration.genesis_hash.to_hex(),
        "epoch": configuration.epoch,
        "token": {"symbol": "ROOT", "decimals": 18},
        "slip44": 1,
    });
    let chain = IdChain::load(&profile, &description.to_string())?;
    // The fees that judge the next block. The configuration states the tip's, which are others when a
    // milestone starts at the next block.
    let call = checked.api().fees(&[])?;
    let fees = client
        .exchange_v2(&checked, call.request(), |r| call.decode(r))
        .await?;
    let schedule = fee_schedule_for_next_block(&fees)?;

    // A new post-quantum account from a fresh phrase (a throwaway: it is never printed).
    let phrase = Mnemonic::generate()?;
    let account = IdAccount::from_phrase(
        &profile,
        &phrase,
        &iceroot_sdk::AccountOptions {
            account: 0,
            index: 0,
            passphrase: "",
        },
    )?;
    let new_address = account.address_text(chain.hrp());
    println!("new ML-DSA-65 account {new_address}");
    let call = checked
        .api()
        .account_balance(&new_address, None, &[Currency::root()])?;
    let balance = client
        .exchange_v2(&checked, call.request(), |r| call.decode(r))
        .await?;
    println!(
        "new account balance before: {} (exists {})",
        balance.balances.first().map_or(0, |b| b.value.magnitude),
        balance.metadata.exists
    );

    // The funded development key: its address must be the one the genesis names.
    let seed = hex_to_bytes(&setting("ICEROOT_FUNDED_SEED")?)?;
    let funded = MlDsaKey::from_seed_bytes(&seed)?;
    let funded_address = funded.address().to_text(chain.hrp());
    if funded_address != setting("ICEROOT_FUNDED_ADDRESS")? {
        return Err("the funded seed does not give the funded address".into());
    }
    let call = checked.api().account_details(&funded_address, false)?;
    let details = client
        .exchange_v2(&checked, call.request(), |r| call.decode(r))
        .await?;
    let nonce = details.next_nonce().ok_or("the nonce is exhausted")?;
    println!("funded {funded_address} nonce {nonce}");

    // Build, sign, check it reads back, submit.
    let amount = parse_base_units("1000000000000000000")?; // 1 ROOT
    let builder = IdBuilder::new(&chain, schedule, funded.address(), nonce)?;
    let draft = builder.transfer(&[(account.address(), amount)])?;
    println!(
        "draft {} length {} fee {} floor {}",
        draft.kind().name(),
        draft.length(),
        draft.fee(),
        draft.fee_floor()
    );
    let signed = draft.sign(&[(0, &funded)])?;
    println!("tx id {}", signed.id_hex());
    let call = checked
        .api()
        .submit(&[Submission::signed(signed.bytes())?])?;
    // From here on an error does not mean "not sent": the node may have the transfer already.
    let id = signed.id_hex();
    let answer = client
        .exchange_v2(&checked, call.request(), |r| call.decode(r))
        .await
        .map_err(|error| {
            format!("no clear answer: the node may have taken transaction {id}, look for it before you run this again: {error}")
        })?;
    println!("submit accepted: {}", answer.any_accepted());
    if !answer.any_accepted() {
        return Err(format!("not accepted: {answer:?}").into());
    }

    // Wait for the block that holds it: the new account then exists with the amount.
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let call = checked
            .api()
            .account_balance(&new_address, None, &[Currency::root()])?;
        // A read that fails says nothing about the transfer: ask again.
        let after = match client
            .exchange_v2(&checked, call.request(), |r| call.decode(r))
            .await
        {
            Ok(after) => after,
            Err(error) => {
                println!("the balance could not be read, asking again: {error}");
                continue;
            }
        };
        let held = after.balances.first().map_or(0, |b| b.value.magnitude);
        if held > 0 {
            println!(
                "new account balance after: {} at block {} ({})",
                held,
                after.block_identifier.index,
                after.block_identifier.hash.to_hex()
            );
            return Ok(());
        }
    }
    Err(format!("the node accepted transaction {id}, but it was not seen in a block in time: look for it before you run this again").into())
}

fn hex_to_bytes(text: &str) -> Result<Vec<u8>, String> {
    if !text.len().is_multiple_of(2) {
        return Err("odd hex".to_owned());
    }
    text.as_bytes()
        .chunks(2)
        .map(|pair| {
            let digits = std::str::from_utf8(pair).map_err(|e| e.to_string())?;
            u8::from_str_radix(digits, 16).map_err(|e| e.to_string())
        })
        .collect()
}
