//! The JSON form of the client's values (feature `serde`).
//!
//! Every binding of the SDK exchanges these values as JSON, so the form is part of the contract:
//!
//! - Field names are in camel case (`senderPublicKey`), and enum values are lower-case words joined
//!   by hyphens (`resigned-temporary`, `low-fee`).
//! - An asset id is `ROOT` or 64 hex digits.

use serde::de::{self, Deserializer};
use serde::ser::Serializer;
use serde::{Deserialize, Serialize};

use crate::request::{Relay, Response};
use crate::types::AssetId;

// ------------------------------------------------------------------------------------------------
// Asset ids

impl Serialize for AssetId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for AssetId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <std::borrow::Cow<'de, str>>::deserialize(deserializer)?;
        AssetId::parse(&text).ok_or_else(|| {
            de::Error::custom(format!(
                "{text:?} is not an asset id (ROOT or 64 hex digits)"
            ))
        })
    }
}

// ------------------------------------------------------------------------------------------------
// Relays and responses

impl Serialize for Relay {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Relay {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <std::borrow::Cow<'de, str>>::deserialize(deserializer)?;
        Relay::parse(&text).map_err(de::Error::custom)
    }
}

/// A response: `{ status, headers: [[name, value]], body }`, the body being the text the node
/// sent (node APIs answer JSON, which is UTF-8).
#[derive(Serialize, Deserialize)]
struct ResponseRepr<'a> {
    status: u16,
    #[serde(default)]
    headers: Vec<(String, String)>,
    #[serde(borrow)]
    body: std::borrow::Cow<'a, str>,
}

impl Serialize for Response {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let body = std::str::from_utf8(self.body())
            .map_err(|_| serde::ser::Error::custom("the response body is not UTF-8 text"))?;
        ResponseRepr {
            status: self.status(),
            headers: self.headers().to_vec(),
            body: std::borrow::Cow::Borrowed(body),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Response {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let repr = ResponseRepr::deserialize(deserializer)?;
        let mut response = Response::new(repr.status, repr.body.into_owned().into_bytes());
        for (name, value) in repr.headers {
            response = response.with_header(name, value);
        }
        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn assets() {
        assert_eq!(serde_json::to_value(AssetId::ROOT).unwrap(), json!("ROOT"));
        let id = AssetId::from_bytes([0xab; 32]);
        let text = serde_json::to_value(id).unwrap();
        assert_eq!(text, json!("ab".repeat(32)));
        assert_eq!(serde_json::from_value::<AssetId>(text).unwrap(), id);
        assert_eq!(
            serde_json::from_value::<AssetId>(json!("AB".repeat(32))).unwrap(),
            id
        );
        assert_eq!(
            serde_json::from_value::<AssetId>(json!("00".repeat(32))).unwrap(),
            AssetId::ROOT
        );
        for bad in ["root", "ab", "zz".repeat(32).as_str()] {
            assert!(
                serde_json::from_value::<AssetId>(json!(bad)).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn relays_and_responses() {
        let relay: Relay = serde_json::from_value(json!("http://127.0.0.1:4003/api/")).unwrap();
        assert_eq!(
            serde_json::to_value(&relay).unwrap(),
            json!("http://127.0.0.1:4003/api")
        );
        assert!(serde_json::from_value::<Relay>(json!("ftp://x")).is_err());

        let response = Response::new(429, "{}").with_header("Retry-After", "3");
        let value = serde_json::to_value(&response).unwrap();
        assert_eq!(
            value,
            json!({ "status": 429, "headers": [["Retry-After", "3"]], "body": "{}" })
        );
        assert_eq!(serde_json::from_value::<Response>(value).unwrap(), response);
        let bare: Response = serde_json::from_value(json!({ "status": 200, "body": "" })).unwrap();
        assert_eq!(bare, Response::new(200, ""));
        assert!(serde_json::to_value(Response::new(200, vec![0xff])).is_err());
    }
}
