//! ROOT amounts: whole numbers of base units in 128 bits, at 18 decimals.
//!
//! One ROOT is 10^18 base units. Two texts exist and must not be mixed up:
//!
//! - the **display text** of a person, such as `1.5`, with a point and at most 18 decimals
//!   ([`parse_root`], [`format_root`]);
//! - the **base-unit text** of the wire and the node API, such as `1500000000000000000`: ASCII
//!   digits only, no sign, no leading zero, no point, at most 2^128 - 1 ([`parse_base_units`],
//!   [`base_units_text`]).
//!
//! The value type is the core's [`Amount`] (128 bits). Nothing here uses floating point.

use heartwood_primitives::amount::Amount as WireAmount;
use heartwood_primitives::asset::AssetId as WireAsset;
use iceroot_sdk_core::amount::{Amount, AssetId, FormatOptions};

use crate::error::Error;

/// The symbol of ROOT.
pub const ROOT_SYMBOL: &str = "ROOT";

/// The decimals of ROOT.
pub const ROOT_DECIMALS: u8 = 18;

/// One ROOT in base units.
pub const ONE_ROOT: Amount = Amount::from_base_units(1_000_000_000_000_000_000);

/// The amount of the display text `text` of ROOT, such as `1.5`.
///
/// The text is digits with at most one point, at least one digit on each side of a point and at
/// most 18 digits after it. A sign, an exponent, a space or a group separator is refused.
pub fn parse_root(text: &str) -> Result<Amount, Error> {
    Ok(Amount::parse(text, ROOT_DECIMALS)?)
}

/// The display text of `amount` of ROOT, without trailing zeros after the point.
pub fn format_root(amount: Amount, options: FormatOptions) -> String {
    amount.format(ROOT_DECIMALS, options)
}

/// The amount of the base-unit text `text`: ASCII digits only, no leading zero (`0` alone is
/// zero), no sign, point, exponent or space, at most 2^128 - 1.
pub fn parse_base_units(text: &str) -> Result<Amount, Error> {
    Ok(from_wire(WireAmount::parse(text)?))
}

/// The base-unit text of `amount`.
pub fn base_units_text(amount: Amount) -> String {
    to_wire(amount).to_string()
}

/// Heartwood Core's amount for `amount`, for its builders.
pub const fn to_wire(amount: Amount) -> WireAmount {
    WireAmount::new(amount.base_units())
}

/// The amount for Heartwood Core's.
pub const fn from_wire(amount: WireAmount) -> Amount {
    Amount::from_base_units(amount.units())
}

/// ROOT's asset id: 32 zero bytes.
pub const fn root_asset() -> AssetId {
    AssetId::ROOT
}

/// The asset id in `text`: 64 lower-case hexadecimal digits. A character outside `0-9a-f` is
/// refused first, whatever the length; lower-case hexadecimal of another length is refused next.
pub fn parse_asset_id(text: &str) -> Result<AssetId, Error> {
    Ok(AssetId::from_bytes(*WireAsset::parse_hex(text)?.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use heartwood_primitives::asset::ROOT_DECIMALS as WIRE_ROOT_DECIMALS;

    #[test]
    fn root_has_the_decimals_heartwood_states() {
        assert_eq!(u32::from(ROOT_DECIMALS), WIRE_ROOT_DECIMALS);
        assert_eq!(
            ONE_ROOT.base_units(),
            heartwood_primitives::asset::ONE_ROOT.units()
        );
    }
}
