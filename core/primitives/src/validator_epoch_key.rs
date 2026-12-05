//! Signed validator messages for epoch key rotation.
use crate::hash::CryptoHash;
use crate::types::validator_stake::ValidatorStake;
use crate::types::{AccountId, Balance, EpochId, ValidatorStakeV2};
use borsh::{BorshDeserialize, BorshSerialize};
use near_crypto::{PublicKey, Signature};
use near_schema_checker_lib::ProtocolSchema;

/// Maximum number of independent key commitments a producer may include per block.
pub const MAX_COMMITMENTS_PER_BLOCK: usize = 4;

#[derive(
    Clone,
    Debug,
    PartialEq,
    Eq,
    BorshSerialize,
    BorshDeserialize,
    ProtocolSchema,
    serde::Serialize,
    serde::Deserialize,
)]
pub struct ValidatorEpochKeyCommitment {
    pub account_id: AccountId,
    pub public_key: PublicKey,
    pub authorization: EpochKeyAuthorization,
}

/// Authorizes the key for the epoch after `next_epoch_id`.
#[derive(
    BorshSerialize,
    BorshDeserialize,
    PartialEq,
    Eq,
    Clone,
    Debug,
    serde::Serialize,
    serde::Deserialize,
    ProtocolSchema,
)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct EpochKeyAuthorization {
    pub staking_key: PublicKey,
    pub next_epoch_id: EpochId,
    pub signature: Signature,
}

/// Locate a prepared secret using the public registration and selection context.
pub fn epoch_key_filename(
    chain_id: &str,
    account: &AccountId,
    identity: CryptoHash,
    anchor: &EpochId,
) -> String {
    format!("{}.json", CryptoHash::hash_borsh((chain_id, account, identity, anchor)))
}

impl EpochKeyAuthorization {
    pub fn signing_hash(
        chain_id: &str,
        account_id: &AccountId,
        next_epoch_id: &EpochId,
        public_key: &PublicKey,
    ) -> CryptoHash {
        CryptoHash::hash_borsh((
            "NEAR_VALIDATOR_EPOCH_KEY_COMMITMENT_V1",
            chain_id,
            account_id,
            next_epoch_id,
            public_key,
        ))
    }

    pub fn verify(&self, chain_id: &str, account_id: &AccountId, public_key: &PublicKey) -> bool {
        self.staking_key.key_type().is_post_quantum()
            && self.signature.verify(
                Self::signing_hash(chain_id, account_id, &self.next_epoch_id, public_key).as_ref(),
                &self.staking_key,
            )
    }

    pub fn identity(&self) -> CryptoHash {
        CryptoHash::hash_borsh(&self.staking_key)
    }
}

impl From<ValidatorEpochKeyCommitment> for ValidatorStake {
    fn from(message: ValidatorEpochKeyCommitment) -> Self {
        Self::V2(ValidatorStakeV2 {
            account_id: message.account_id,
            public_key: message.public_key,
            stake: Balance::ZERO,
            staking_key_hash: message.authorization.identity(),
            authorization: Some(Box::new(message.authorization)),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use near_crypto::{KeyType, SecretKey};

    #[test]
    fn commitment_is_bound_to_chain_account_epoch_and_key() {
        let id: AccountId = "alice".parse().unwrap();
        let anchor = EpochId(CryptoHash::hash_bytes(b"anchor"));
        let identity = SecretKey::from_random(KeyType::MLDSA65);
        let key = SecretKey::from_random(KeyType::ED25519).public_key();
        let digest = EpochKeyAuthorization::signing_hash("chain", &id, &anchor, &key);
        let auth = EpochKeyAuthorization {
            staking_key: identity.public_key(),
            next_epoch_id: anchor,
            signature: identity.sign(digest.as_bytes()),
        };
        assert!(auth.verify("chain", &id, &key));
        assert!(!auth.verify("other", &id, &key));
        assert!(!auth.verify("chain", &"bob".parse().unwrap(), &key));
        assert!(!auth.verify("chain", &id, &SecretKey::from_random(KeyType::ED25519).public_key()));
        let mut proposal = ValidatorStake::from(ValidatorEpochKeyCommitment {
            account_id: id,
            public_key: key,
            authorization: auth,
        });
        assert!(proposal.valid_commitment("chain", &anchor));
        assert!(!proposal.valid_commitment("chain", &EpochId::default()));
        *proposal.stake_mut() = Balance::from_near(1);
        assert!(!proposal.valid_commitment("chain", &anchor));
    }
}
