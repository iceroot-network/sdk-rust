//! Message signatures of the chain's own format: ML-DSA-65 over the off-chain message's signing
//! message.
//!
//! The signing message is the one of Heartwood Core's `offchain_message`: the message tag, the
//! chain id, the genesis hash and the SHA-256 of the UTF-8 text. A message signature is therefore
//! bound to one chain and can never be a signature on a transaction, a block or a proof, and the
//! network and algorithm fields below are labels the signature itself covers by its bytes.
//!
//! [`sign`] is the plain path. It refuses what [`iceroot_sdk_core::message::plain_text`] refuses
//! in every profile: bytes that are not UTF-8 text, an ownership proof's or an account link's
//! text, and any sign-in message of version 1 or 2, so that a website cannot have a sign-in
//! signed through it. A sign-in message is signed only by [`crate::signin::sign`], which checks
//! it first.

use heartwood_primitives::mldsa::{self, CrossCheckPolicy, InputKind, Sampling};
use heartwood_primitives::signing::{self, offchain_message};
use heartwood_primitives::{AnyPublicKey, AnySignature};

use crate::chain::IdChain;
use crate::error::Error;
use crate::key::MlDsaKey;

/// The algorithm name of message signatures on the chain's own format.
pub const ALGORITHM: &str = "ml-dsa-65";

/// A message signature: the key that made it, the signature and the network it is bound to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageSignature {
    /// The signer's public key.
    pub public_key: AnyPublicKey,
    /// The signature.
    pub signature: AnySignature,
    /// The name of the network whose chain id and genesis hash the signature is bound to.
    pub network: String,
}

/// The signature of the text `message` by `key` on `chain`, hedged.
///
/// # Errors
///
/// [`Error::Core`] with `InvalidArgument` for bytes that are not text a plain signature may cover
/// (see the module documentation); [`crate::ChainProblem::NoGenesis`] for a network without a
/// genesis.
pub fn sign(chain: &IdChain, key: &MlDsaKey, message: &[u8]) -> Result<MessageSignature, Error> {
    let text = iceroot_sdk_core::message::plain_text(message)?;
    signature_of(chain, key, text)
}

/// The signature of `text`, without the refusals of [`sign`]. Crate-private: it signs a sign-in
/// message, which only [`crate::signin::sign`] does after its checks.
pub(crate) fn signature_of(
    chain: &IdChain,
    key: &MlDsaKey,
    text: &str,
) -> Result<MessageSignature, Error> {
    let scope = chain.signing_scope()?;
    let signed = offchain_message(&scope.chain, scope.context, text);
    Ok(MessageSignature {
        public_key: key.public_key().clone(),
        signature: key.sign(&signed)?,
        network: chain.name().to_owned(),
    })
}

/// Whether `signature` is `public_key`'s signature of `text` on `chain`, by Heartwood Core's
/// verifier (a network without a genesis, or a verifier that cannot start, gives `false`).
pub fn verify(
    chain: &IdChain,
    text: &str,
    public_key: &AnyPublicKey,
    signature: &AnySignature,
) -> bool {
    let Ok(scope) = chain.signing_scope() else {
        return false;
    };
    // The self-test runs once per process: a pass is remembered, and it need not be repeated.
    if !mldsa::self_test_has_passed() && mldsa::selftest::run().is_err() {
        return false;
    }
    let policy = CrossCheckPolicy {
        transactions: Sampling { every: 1 },
        consensus_objects: mldsa::AfterAccept,
    };
    let signed = offchain_message(&scope.chain, scope.context, text);
    signing::verify(
        &policy,
        InputKind::Transaction,
        public_key,
        &signed,
        signature,
    )
}
