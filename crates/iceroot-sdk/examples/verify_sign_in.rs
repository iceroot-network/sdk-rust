//! The server's check of a signed sign-in message of version 2: the message is parsed against the
//! website's origin and the key's own address, the times are checked, and the ML-DSA-65 signature
//! is verified with Heartwood Core's verifier. The nonce that comes back is compared with the one
//! the server issued, and spent.
//!
//! ```sh
//! ICEROOT_NETWORK_FILE=network.json ICEROOT_MESSAGE_FILE=message.txt ICEROOT_ORIGIN=https://validators.example \
//!     ICEROOT_PUBLIC_KEY=<hex> ICEROOT_SIGNATURE=<hex> cargo run -p iceroot-sdk --example verify_sign_in
//! ```

use iceroot_sdk::Profile;
use iceroot_sdk::profile::IdDevnetOptions;
use iceroot_sdk::signin::SignInExpected;
use iceroot_sdk_id::wire::{AnyPublicKey, AnySignature, SchemeId};
use iceroot_sdk_id::{IdAddress, IdChain, signin};

fn setting(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("{name} is not set"))
}

fn bytes(hex: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).map_err(Into::into))
        .collect()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The chain the website serves, from the network description it was configured with.
    let chain = IdChain::load(
        &Profile::id_devnet(IdDevnetOptions::default())?,
        &std::fs::read_to_string(setting("ICEROOT_NETWORK_FILE")?)?,
    )?;
    let message = std::fs::read_to_string(setting("ICEROOT_MESSAGE_FILE")?)?;
    let public_hex = setting("ICEROOT_PUBLIC_KEY")?;
    let public = AnyPublicKey::from_bytes(SchemeId::MlDsa65, &bytes(&public_hex)?)?;
    let signature =
        AnySignature::from_bytes(SchemeId::MlDsa65, &bytes(&setting("ICEROOT_SIGNATURE")?)?)?;
    let address = IdAddress::from_public_key(&public).to_text(chain.hrp());
    let now_ms = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_millis(),
    )?;

    let challenge = signin::verify(
        &chain,
        &message,
        &SignInExpected {
            origin: Some(&setting("ICEROOT_ORIGIN")?),
            public_key: Some(&public_hex),
            address: Some(&address),
        },
        now_ms,
        &signature,
    )?;
    // Compare with the nonce this server issued for the challenge, then consume it.
    println!(
        "signed in as {} with nonce {}",
        challenge.address, challenge.nonce
    );
    Ok(())
}
