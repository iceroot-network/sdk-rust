//! Reads the active validators of a devnet through the node API client: connect to a relay, hold it
//! to the chain whose id and genesis hash are given, and list the validators a page at a time.
//!
//! ```sh
//! ICEROOT_RELAY=https://api-devnet.iceroot.com/api ICEROOT_CHAIN_ID=27668 ICEROOT_GENESIS_HASH=<64 hex digits> \
//!     cargo run -p iceroot-sdk --features http --example validators
//! ```

use iceroot_sdk::api::v2::{ChainPin, Hash32, Paging, Unchecked, ValidatorStatus};
use iceroot_sdk::api::{HttpClient, Relay};

fn setting(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("{name} is not set"))
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let relay = Relay::parse(&setting("ICEROOT_RELAY")?)?;
    let client = HttpClient::new(vec![relay.clone()])?;

    // The pin: a relay of another chain is refused before anything else of it is used.
    let genesis = Hash32::from_hex(&setting("ICEROOT_GENESIS_HASH")?)
        .ok_or("the genesis hash is 64 hex digits")?;
    let pin = ChainPin::new(
        Some(setting("ICEROOT_CHAIN_ID")?.parse()?),
        Some(*genesis.as_bytes()),
    )?;
    let network = client.network_list_v2(&relay).await?;
    let name = &network
        .network_identifiers
        .first()
        .ok_or("the relay serves no network")?
        .network;
    let checked = client
        .connect_v2(&relay, &Unchecked::new(pin, name)?)
        .await?;

    // A page at a time; a page that says more remain names where the next one starts.
    let mut paging = Paging::new(0, 100)?;
    loop {
        let page = client
            .send_v2(&checked, |api| {
                api.validator_list(&[ValidatorStatus::Active], paging, false)
            })
            .await?;
        for validator in &page.validators {
            println!("{} {}", validator.name, validator.address);
        }
        match page.next_offset {
            Some(offset) => paging = Paging::new(u32::try_from(offset)?, 100)?,
            None => return Ok(()),
        }
    }
}
