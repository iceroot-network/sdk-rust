//! The types of Heartwood Core that appear in this crate's signatures, re-exported.
//!
//! A host of this crate (the SDK's bindings) reads and writes keys, signatures and witness entries
//! in its own forms and needs these types to do it; naming them here keeps the dependency on
//! Heartwood Core in one place.

pub use heartwood_crypto_id::transactions::builders::BuildError;
pub use heartwood_crypto_id::transactions::codec::{Transaction, TxRules, Witness};
pub use heartwood_crypto_id::transactions::registry::OperationKind;
pub use heartwood_crypto_id::transactions::serialiser::encode_unsigned;
pub use heartwood_crypto_id::transactions::types::{
    AuthorizationEntry, Operation, ProvenKey, RotateTarget,
};
pub use heartwood_crypto_id::transactions::verifier::{Authentication, VerifyError};
pub use heartwood_crypto_id::utils::fee_floor::addon_key;
pub use heartwood_primitives_id::mldsa::{self, CrossCheckPolicy, Sampling};
pub use heartwood_primitives_id::{AnyPublicKey, AnySignature, KeyRole, SchemeId, SigningScope};
