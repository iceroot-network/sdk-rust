//! Network profiles: the wrapper's plain profile objects, read into the core's profiles.

use iceroot_sdk::Profile;
use iceroot_sdk::profile::{Capability, IdDevnetOptions};
use serde_json::{Map, Value, json};

use crate::error::{BindingError, Result};
use crate::json;

/// The profile described by `json`, the wrapper's profile object:
/// `{ id, backend, api: { relays, indexer? }, chain: { chainId?, genesisHash? }, keyScheme }`.
///
/// The one profile there is is the IceRoot chain's own formats: the `iceroot` backend with
/// ML-DSA-65 keys (`slip10-mldsa65`). Any other backend or key scheme is refused.
pub fn from_json(json: &str) -> Result<Profile> {
    let object = json::parse_object(json, "the profile")?;
    read(&object)
}

/// The profile as the wrapper's profile object, in JSON.
pub fn to_json(profile: &Profile) -> String {
    write(profile).to_string()
}

/// The capabilities of the profile, by name.
pub fn capabilities(profile: &Profile) -> Vec<String> {
    profile
        .capabilities()
        .iter()
        .map(|capability| capability.as_str().to_owned())
        .collect()
}

/// Whether the profile has the capability `name`.
pub fn has(profile: &Profile, name: &str) -> bool {
    Capability::parse(name).is_some_and(|capability| profile.capabilities().has(capability))
}

fn read(object: &Map<String, Value>) -> Result<Profile> {
    let id = json::string(object, "id")?;
    if id.is_empty() {
        return Err(BindingError::profile("a profile needs an id"));
    }
    let api = json::object(json::member(object, "api")?, "api")?;
    let relays = json::array(api, "relays")?
        .iter()
        .map(|relay| {
            relay
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| BindingError::profile("a relay URL is not a string"))
        })
        .collect::<Result<Vec<_>>>()?;
    let indexer = json::optional_string(api, "indexer")?.map(str::to_owned);
    let chain = json::object(json::member(object, "chain")?, "chain")?;
    // Never reinterpret a serialized offline chain as a connectable devnet.
    if id == "id-offline" || json::optional_string(chain, "hrp")?.is_some_and(|hrp| hrp != "tice") {
        return Err(BindingError::profile(
            "a network profile requires the tice prefix",
        ));
    }
    let backend = json::string(object, "backend")?;
    let key_scheme = json::string(object, "keyScheme")?;
    let profile = match (backend, key_scheme) {
        // The core refuses a bad relay, indexer, chain id or genesis hash with its own
        // InvalidProfile.
        ("iceroot", "slip10-mldsa65") => Profile::id_devnet(IdDevnetOptions {
            relays,
            indexer,
            chain_id: json::optional_string(chain, "chainId")?.map(str::to_owned),
            genesis_hash: json::optional_string(chain, "genesisHash")?.map(str::to_owned),
        })?,
        _ => {
            return Err(BindingError::profile(format!(
                "no profile has the backend {backend:?} with the key scheme {key_scheme:?}"
            )));
        }
    };
    Ok(profile.with_id(id))
}

fn write(profile: &Profile) -> Value {
    let chain = profile.chain();
    let mut identity = Map::new();
    if let Some(hrp) = chain.hrp {
        identity.insert("hrp".into(), json!(hrp.as_str()));
    }
    if let Some(chain_id) = &chain.chain_id {
        identity.insert("chainId".into(), json!(chain_id));
    }
    if let Some(genesis_hash) = &chain.genesis_hash {
        identity.insert("genesisHash".into(), json!(genesis_hash));
    }
    let endpoints = profile.endpoints();
    let mut api = Map::new();
    api.insert("relays".into(), json!(endpoints.relays));
    if let Some(indexer) = &endpoints.indexer {
        api.insert("indexer".into(), json!(indexer));
    }
    json!({
        "id": profile.id(),
        "backend": profile.backend().as_str(),
        "api": api,
        "chain": identity,
        "keyScheme": profile.key_scheme().as_str(),
        "coinType": profile.coin_type(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id_devnet(api_extra: &str, chain: &str) -> String {
        format!(
            r#"{{"id":"id-devnet","backend":"iceroot","api":{{"relays":["http://127.0.0.1:4003/api"]{api_extra}}},"chain":{{{chain}}},"keyScheme":"slip10-mldsa65","coinType":1}}"#
        )
    }

    #[test]
    fn an_id_profile_round_trips() {
        let profile = from_json(&id_devnet("", "")).unwrap();
        assert!(!capabilities(&profile).is_empty());
        assert!(!has(&profile, "no such capability"));
        let again = from_json(&to_json(&profile)).unwrap();
        assert_eq!(again, profile);
    }

    #[test]
    fn profiles_of_other_backends_are_refused() {
        for json in [
            id_devnet("", "").replace("iceroot", "solar-compat"),
            id_devnet("", "").replace("slip10-mldsa65", "bip32-secp256k1"),
            id_devnet("", "").replace(r#""id":"id-devnet""#, r#""id":"""#),
        ] {
            let error = from_json(&json).unwrap_err();
            assert!(
                ["InvalidProfile", "InvalidArgument"].contains(&error.code()),
                "{json}: {error:?}"
            );
        }
    }

    #[test]
    fn an_id_profile_is_checked_when_it_is_read() {
        let hash = "AB".repeat(32);
        let profile = from_json(&id_devnet(
            r#","indexer":"https://indexer.example""#,
            &format!(r#""chainId":"27668","genesisHash":"{hash}""#),
        ))
        .unwrap();
        assert_eq!(profile.chain().pinned_chain_id(), Ok(Some(27668)));
        assert_eq!(
            profile.chain().genesis_hash.as_deref(),
            Some("ab".repeat(32).as_str())
        );
        // Each bad option is refused on its own, with the core's code.
        for json in [
            id_devnet("", "").replace("http://127.0.0.1:4003/api", "ftp://node.example/api"),
            id_devnet(r#","indexer":"indexer.example""#, ""),
            id_devnet("", r#""chainId":"0""#),
            id_devnet("", &format!(r#""genesisHash":"{}""#, "ab".repeat(33))),
        ] {
            let error = from_json(&json).unwrap_err();
            assert_eq!(error.code(), "InvalidProfile", "{json}: {error:?}");
        }
    }
}
