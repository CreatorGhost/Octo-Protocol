//! Typed EVM chain configuration: an EIP-155 chain id and its derivation context, kept together.
//!
//! Key material is sealed under a chain-scoped AAD context, `octo:eip155:<chain_id>` (see
//! [`crate::signer::seal_context`]). Passing a chain id and a context around as two independent
//! values lets them disagree — e.g. a key sealed for chain 1 being used while the caller believes
//! it is on chain 137. [`EvmChainConfig`] holds both, builds the context *from* the chain id, and
//! rejects any externally supplied pair that does not match.
//!
//! Nothing here touches secret material; every value is public configuration.

use thiserror::Error;

/// Prefix of the chain-scoped derivation/sealing context (`octo:eip155:<chain_id>`).
pub const DERIVATION_CONTEXT_PREFIX: &str = "octo:eip155:";

/// BIP-44 coin type shared by all EVM chains (the chain id is *not* part of the derivation path).
pub const EVM_COIN_TYPE: u32 = 60;

/// Errors from building or checking an [`EvmChainConfig`]. Messages carry only public values.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ChainConfigError {
    /// Zero is not a valid EIP-155 chain id.
    #[error("chain id must be non-zero")]
    ZeroChainId,

    /// The derivation context was not exactly `octo:eip155:<canonical decimal chain id>`.
    #[error("malformed derivation context")]
    MalformedContext,

    /// A chain id disagreed with the configured one (directly or via the derivation context).
    #[error("chain id mismatch: configured {expected}, got {actual}")]
    ChainIdMismatch {
        /// The chain id this configuration is for.
        expected: u64,
        /// The chain id that was supplied.
        actual: u64,
    },
}

/// An EIP-155 chain id together with its derivation context.
///
/// The two fields cannot disagree: the context is always `octo:eip155:<chain_id>` and the only
/// ways to construct a value are [`EvmChainConfig::new`] (context derived from the id) and
/// [`EvmChainConfig::from_parts`] (supplied context must match the id).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EvmChainConfig {
    chain_id: u64,
    derivation_context: String,
}

impl EvmChainConfig {
    /// Configuration for `chain_id`, with the context derived from it.
    ///
    /// Returns [`ChainConfigError::ZeroChainId`] for `0`.
    pub fn new(chain_id: u64) -> Result<Self, ChainConfigError> {
        if chain_id == 0 {
            return Err(ChainConfigError::ZeroChainId);
        }
        Ok(Self {
            chain_id,
            derivation_context: format!("{DERIVATION_CONTEXT_PREFIX}{chain_id}"),
        })
    }

    /// Configuration from an externally supplied chain id *and* derivation context (for example
    /// both read from settings or a stored record), rejecting them if they disagree.
    ///
    /// Returns [`ChainConfigError::ZeroChainId`], [`ChainConfigError::MalformedContext`], or
    /// [`ChainConfigError::ChainIdMismatch`] (`expected` = `chain_id`, `actual` = the id encoded in
    /// the context).
    pub fn from_parts(chain_id: u64, derivation_context: &str) -> Result<Self, ChainConfigError> {
        let config = Self::new(chain_id)?;
        let context_chain_id = Self::parse_derivation_context(derivation_context)?;
        config.ensure_chain_id(context_chain_id)?;
        Ok(config)
    }

    /// Extract the chain id from a derivation context.
    ///
    /// Strict: the context must be exactly `octo:eip155:` followed by the canonical decimal form of
    /// a non-zero `u64` — no sign, whitespace, leading zeros or trailing characters. A looser parse
    /// would accept strings (`octo:eip155:01`) that name the same chain but are a *different* AAD
    /// string, so a key sealed under one could not be opened under the other.
    pub fn parse_derivation_context(context: &str) -> Result<u64, ChainConfigError> {
        let digits = context
            .strip_prefix(DERIVATION_CONTEXT_PREFIX)
            .ok_or(ChainConfigError::MalformedContext)?;
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ChainConfigError::MalformedContext);
        }
        let chain_id: u64 = digits
            .parse()
            .map_err(|_| ChainConfigError::MalformedContext)?;
        if chain_id.to_string() != digits {
            return Err(ChainConfigError::MalformedContext);
        }
        if chain_id == 0 {
            return Err(ChainConfigError::ZeroChainId);
        }
        Ok(chain_id)
    }

    /// The EIP-155 chain id.
    #[must_use]
    pub fn chain_id(&self) -> u64 {
        self.chain_id
    }

    /// The chain-scoped derivation/sealing context, `octo:eip155:<chain_id>`.
    #[must_use]
    pub fn derivation_context(&self) -> &str {
        &self.derivation_context
    }

    /// The BIP-44 coin type used for derivation on this chain ([`EVM_COIN_TYPE`]).
    #[must_use]
    pub fn coin_type(&self) -> u32 {
        EVM_COIN_TYPE
    }

    /// Check that `chain_id` is this configuration's chain.
    pub fn ensure_chain_id(&self, chain_id: u64) -> Result<(), ChainConfigError> {
        if chain_id == self.chain_id {
            Ok(())
        } else {
            Err(ChainConfigError::ChainIdMismatch {
                expected: self.chain_id,
                actual: chain_id,
            })
        }
    }

    /// Check that `context` is this configuration's derivation context, rejecting a malformed
    /// context, or one for a different chain, with the corresponding error.
    pub fn ensure_derivation_context(&self, context: &str) -> Result<(), ChainConfigError> {
        self.ensure_chain_id(Self::parse_derivation_context(context)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_derives_the_context_from_the_chain_id() {
        let config = EvmChainConfig::new(1).unwrap();

        assert_eq!(config.chain_id(), 1);
        assert_eq!(config.derivation_context(), "octo:eip155:1");
        assert_eq!(config.coin_type(), 60);
    }

    #[test]
    fn new_handles_well_known_and_boundary_chain_ids() {
        for (id, context) in [
            (1_u64, "octo:eip155:1"),
            (137, "octo:eip155:137"),
            (11_155_111, "octo:eip155:11155111"),
            (u64::MAX, "octo:eip155:18446744073709551615"),
        ] {
            assert_eq!(EvmChainConfig::new(id).unwrap().derivation_context(), context);
        }
    }

    #[test]
    fn new_rejects_chain_id_zero() {
        assert_eq!(EvmChainConfig::new(0), Err(ChainConfigError::ZeroChainId));
    }

    #[test]
    fn the_context_matches_the_one_used_for_sealing_keys() {
        for id in [1_u64, 10, 137, 42_161, u64::MAX] {
            assert_eq!(
                EvmChainConfig::new(id).unwrap().derivation_context(),
                crate::signer::seal_context(id)
            );
        }
    }

    #[test]
    fn from_parts_accepts_a_matching_pair_and_equals_new() {
        let config = EvmChainConfig::from_parts(137, "octo:eip155:137").unwrap();

        assert_eq!(config, EvmChainConfig::new(137).unwrap());
    }

    #[test]
    fn from_parts_rejects_a_context_for_a_different_chain() {
        assert_eq!(
            EvmChainConfig::from_parts(1, "octo:eip155:137"),
            Err(ChainConfigError::ChainIdMismatch { expected: 1, actual: 137 })
        );
        assert_eq!(
            EvmChainConfig::from_parts(137, "octo:eip155:1"),
            Err(ChainConfigError::ChainIdMismatch { expected: 137, actual: 1 })
        );
    }

    #[test]
    fn from_parts_rejects_a_zero_chain_id_before_comparing() {
        assert_eq!(
            EvmChainConfig::from_parts(0, "octo:eip155:0"),
            Err(ChainConfigError::ZeroChainId)
        );
        assert_eq!(
            EvmChainConfig::from_parts(0, "octo:eip155:1"),
            Err(ChainConfigError::ZeroChainId)
        );
    }

    #[test]
    fn contexts_that_are_not_canonical_are_rejected() {
        for bad in [
            "",
            "octo:eip155:",
            "octo:eip155",
            "octo:eip155:+1",
            "octo:eip155:-1",
            "octo:eip155:01",
            "octo:eip155:001",
            "octo:eip155: 1",
            "octo:eip155:1 ",
            "octo:eip155:1\n",
            "octo:eip155:1.0",
            "octo:eip155:0x1",
            "octo:eip155:1:extra",
            "octo:eip155:١",
            "octo:eip155:18446744073709551616",
            "OCTO:EIP155:1",
            "octo:eip155:1\0",
            "eip155:1",
            "octo:stellar:testnet",
            "octo:testnet",
        ] {
            assert_eq!(
                EvmChainConfig::parse_derivation_context(bad),
                Err(ChainConfigError::MalformedContext),
                "{bad:?}"
            );
            assert_eq!(
                EvmChainConfig::from_parts(1, bad),
                Err(ChainConfigError::MalformedContext),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn a_zero_chain_id_in_the_context_is_rejected() {
        assert_eq!(
            EvmChainConfig::parse_derivation_context("octo:eip155:0"),
            Err(ChainConfigError::ZeroChainId)
        );
    }

    #[test]
    fn parse_round_trips_every_constructed_context() {
        for id in [1_u64, 2, 9, 10, 99, 100, 137, u64::MAX] {
            let config = EvmChainConfig::new(id).unwrap();

            assert_eq!(
                EvmChainConfig::parse_derivation_context(config.derivation_context()),
                Ok(id)
            );
        }
    }

    #[test]
    fn ensure_chain_id_rejects_other_chains() {
        let config = EvmChainConfig::new(1).unwrap();

        assert_eq!(config.ensure_chain_id(1), Ok(()));
        assert_eq!(
            config.ensure_chain_id(5),
            Err(ChainConfigError::ChainIdMismatch { expected: 1, actual: 5 })
        );
        assert_eq!(
            config.ensure_chain_id(0),
            Err(ChainConfigError::ChainIdMismatch { expected: 1, actual: 0 })
        );
    }

    #[test]
    fn ensure_derivation_context_rejects_other_chains_and_malformed_input() {
        let config = EvmChainConfig::new(1).unwrap();

        assert_eq!(config.ensure_derivation_context("octo:eip155:1"), Ok(()));
        assert_eq!(
            config.ensure_derivation_context("octo:eip155:137"),
            Err(ChainConfigError::ChainIdMismatch { expected: 1, actual: 137 })
        );
        assert_eq!(
            config.ensure_derivation_context("octo:eip155:01"),
            Err(ChainConfigError::MalformedContext)
        );
    }

    #[test]
    fn error_messages_contain_only_public_values() {
        assert_eq!(ChainConfigError::ZeroChainId.to_string(), "chain id must be non-zero");
        assert_eq!(
            ChainConfigError::MalformedContext.to_string(),
            "malformed derivation context"
        );
        assert_eq!(
            ChainConfigError::ChainIdMismatch { expected: 1, actual: 137 }.to_string(),
            "chain id mismatch: configured 1, got 137"
        );
    }
}
