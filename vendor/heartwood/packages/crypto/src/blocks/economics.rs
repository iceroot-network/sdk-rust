//! The hash of a block's economic results (`docs/spec/economics.md`).
//!
//! ```text
//! economics_hash = TH("heartwood/economics/v1",
//!       u128 burned_fees
//!     || u8 d || d x ([32] address || u128 amount)    donation payouts, ascending by address
//!     || [32] producer
//!     || u128 forger_payout)
//! ```
//!
//! The order of the donations is fixed by the specification: they are hashed in ascending bytewise
//! order of their addresses whatever order a reader holds them in. A pure function; the rules that
//! produce the figures belong to the state and the forger.

use heartwood_primitives::domain::{DomainTag, tagged_hash};

use super::errors::EncodeError;

/// The figures a block's economic-results hash covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EconomicResults {
    /// The sum over the block's transactions of the burned part of each fee.
    pub burned_fees: u128,
    /// Each donation payout, as `(address, amount)`, in any order; zero amounts are hashed too.
    pub donations: Vec<([u8; 32], u128)>,
    /// The validator account credited.
    pub producer: [u8; 32],
    /// The producer's payout.
    pub forger_payout: u128,
}

impl EconomicResults {
    /// The figures of the genesis block: all zero, no donations, a zero producer.
    pub fn genesis() -> EconomicResults {
        EconomicResults {
            burned_fees: 0,
            donations: Vec::new(),
            producer: [0; 32],
            forger_payout: 0,
        }
    }
}

/// The preimage of the hash after the tag: see the module documentation. More than 255 donations
/// do not fit the count byte.
pub fn economics_preimage(results: &EconomicResults) -> Result<Vec<u8>, EncodeError> {
    let count = u8::try_from(results.donations.len()).map_err(|_| EncodeError::TooManyDonations)?;
    Ok(preimage(results, count))
}

/// The preimage of `results`, whose donation count is `count`.
fn preimage(results: &EconomicResults, count: u8) -> Vec<u8> {
    let mut donations = results.donations.clone();
    donations.sort_unstable();
    let mut out = Vec::with_capacity(16 + 1 + 48 * donations.len() + 32 + 16);
    out.extend_from_slice(&results.burned_fees.to_le_bytes());
    out.push(count);
    for (address, amount) in &donations {
        out.extend_from_slice(address);
        out.extend_from_slice(&amount.to_le_bytes());
    }
    out.extend_from_slice(&results.producer);
    out.extend_from_slice(&results.forger_payout.to_le_bytes());
    out
}

fn tagged(preimage: &[u8]) -> [u8; 32] {
    tagged_hash(DomainTag::Economics, &[preimage])
}

/// The economic-results hash of `results`; the donations are sorted by address first.
pub fn economics_hash(results: &EconomicResults) -> Result<[u8; 32], EncodeError> {
    Ok(tagged(&economics_preimage(results)?))
}

/// The hash of the genesis block's figures: the hash of `EconomicResults::genesis()`.
pub fn genesis_economics_hash() -> [u8; 32] {
    tagged(&preimage(&EconomicResults::genesis(), 0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn hex32(text: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    fn example() -> EconomicResults {
        EconomicResults {
            burned_fees: 1_800_000,
            donations: vec![
                ([0x0e; 32], 95_000_000_000_000_000),
                ([0x0d; 32], 95_000_000_000_000_000),
            ],
            producer: [0x42; 32],
            forger_payout: 1_710_000_000_000_200_002,
        }
    }

    #[test]
    fn the_tag_obeys_the_tag_length_rule() {
        let tag = DomainTag::Economics.as_str();
        assert_eq!(tag, "heartwood/economics/v1");
        assert!(tag.is_ascii() && tag.len() <= 64);
    }

    #[test]
    fn the_specification_example_gives_its_preimage_and_hash() {
        let preimage = economics_preimage(&example()).unwrap();
        assert_eq!(preimage.len(), 161);
        assert_eq!(
            heartwood_primitives::hex::encode(&preimage),
            "40771b00000000000000000000000000020d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0080a925ff81510100000000000000000e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0080a925ff81510100000000000000004242424242424242424242424242424242424242424242424242424242424242420deea5f023bb170000000000000000"
        );
        assert_eq!(
            economics_hash(&example()).unwrap(),
            hex32("66de11453c535f796e3278a895c7d9b04de6f1a98760e98fdd713f2232761902")
        );
    }

    #[test]
    fn the_genesis_value_is_the_hash_of_zero_values() {
        assert_eq!(
            economics_hash(&EconomicResults::genesis()).unwrap(),
            genesis_economics_hash()
        );
        assert_eq!(
            genesis_economics_hash(),
            hex32("16c34a9ffb5218718e4dae5870aab6ea41d53ed8bd3820391f7af75178779d06")
        );
    }

    #[test]
    fn the_count_byte_holds_255_donations_and_no_more() {
        let mut results = EconomicResults::genesis();
        results.donations = (0..255u32)
            .map(|i| {
                let mut address = [0u8; 32];
                address[..4].copy_from_slice(&i.to_be_bytes());
                (address, 1)
            })
            .collect();
        assert!(economics_hash(&results).is_ok());
        results.donations.push(([0xff; 32], 1));
        assert_eq!(economics_hash(&results), Err(EncodeError::TooManyDonations));
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        #[test]
        fn the_order_of_the_donations_given_does_not_change_the_hash(
            burned in any::<u128>(),
            payout in any::<u128>(),
            producer in any::<[u8; 32]>(),
            donations in proptest::collection::vec((any::<[u8; 32]>(), any::<u128>()), 0..12),
        ) {
            let mut results = EconomicResults { burned_fees: burned, donations, producer, forger_payout: payout };
            let forward = economics_hash(&results).unwrap();
            results.donations.reverse();
            prop_assert_eq!(economics_hash(&results).unwrap(), forward);
            let mut ascending = results.donations.clone();
            ascending.sort();
            results.donations = ascending;
            prop_assert_eq!(economics_hash(&results).unwrap(), forward);
        }

        #[test]
        fn every_figure_is_covered(burned in any::<u128>(), payout in any::<u128>()) {
            let base = EconomicResults { burned_fees: burned, donations: vec![], producer: [1; 32], forger_payout: payout };
            let hash = economics_hash(&base).unwrap();
            let mut other = base.clone();
            other.burned_fees = burned.wrapping_add(1);
            prop_assert_ne!(economics_hash(&other).unwrap(), hash);
            let mut other = base.clone();
            other.forger_payout = payout.wrapping_add(1);
            prop_assert_ne!(economics_hash(&other).unwrap(), hash);
            let mut other = base;
            other.producer = [2; 32];
            prop_assert_ne!(economics_hash(&other).unwrap(), hash);
        }
    }
}
