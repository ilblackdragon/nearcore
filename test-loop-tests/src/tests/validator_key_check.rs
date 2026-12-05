use crate::setup::builder::TestLoopBuilder;
use crate::utils::account::create_validator_ids;
use near_async::time::Duration;
use near_chain_configs::test_genesis::ValidatorsSpec;
use near_chain_configs::test_utils::{TESTING_INIT_BALANCE, TESTING_INIT_STAKE};
use near_crypto::KeyType;
use near_o11y::testonly::init_test_logger;
use near_primitives::action::{Action, StakeAction};
use near_primitives::test_utils::create_test_signer;
use near_primitives::types::AccountInfo;
use near_primitives::validator_signer::InMemoryValidatorSigner;
use std::sync::Arc;

#[test]
#[should_panic(expected = "validator key mismatch")]
fn test_validator_key_mismatch_mid_epoch() {
    init_test_logger();

    let epoch_length = 10;
    let mut env = TestLoopBuilder::new().validators(4, 0).epoch_length(epoch_length).build();

    // Run a few blocks into the epoch.
    env.validator_runner().run_until_head_height(3);

    let restart_node_data = &env.node_datas[0];
    let restart_account = restart_node_data.account_id.clone();
    let restart_identifier = restart_node_data.identifier.clone();
    let mut killed_node_state = env.kill_node(&restart_identifier);

    // Replace the signer with one that has a different key for the same account.
    let wrong_signer =
        InMemoryValidatorSigner::from_seed(restart_account, KeyType::ED25519, "wrong_seed");
    killed_node_state.validator_signer = Some(Arc::new(wrong_signer));

    // Restart the node mid-epoch with the wrong key. last_validator_key_check_epoch
    // starts as None, so the first head block processed triggers the check and panics.
    env.restart_node(&format!("{}-restart", restart_identifier), killed_node_state);
    env.validator_runner().run_for_number_of_blocks(1);
}

#[test]
#[should_panic(expected = "validator key mismatch")]
fn test_validator_key_mismatch_after_on_chain_rotation() {
    init_test_logger();

    let epoch_length = 10;
    let accounts = create_validator_ids(3);

    // accounts[2] will stake on-chain with this key...
    let on_chain_key =
        InMemoryValidatorSigner::from_seed(accounts[2].clone(), KeyType::ED25519, "on_chain")
            .public_key();
    // ...but their local validator_signer holds a different key.
    let local_signer =
        InMemoryValidatorSigner::from_seed(accounts[2].clone(), KeyType::ED25519, "local");

    let validators: Vec<AccountInfo> = accounts[..2]
        .iter()
        .map(|account| AccountInfo {
            account_id: account.clone(),
            public_key: create_test_signer(account.as_str()).public_key(),
            amount: TESTING_INIT_STAKE,
        })
        .collect();
    let mut env = TestLoopBuilder::new()
        .validators_spec(ValidatorsSpec::raw(validators, 2, 2, 2))
        .add_non_validator_client(&accounts[2])
        .add_user_account(&accounts[2], TESTING_INIT_BALANCE)
        .epoch_length(epoch_length)
        .build();

    // Set accounts[2]'s local validator_signer to local_signer (K_local).
    env.node_mut(2).client_actor().client.validator_signer.update(Some(Arc::new(local_signer)));

    // Stake accounts[2] on-chain with on_chain_key (K_staking ≠ K_local). This simulates
    // the primary scenario the check is designed to catch: a validator's on-chain key
    // diverges from their local validator_key.json.
    let stake_tx = env.node(0).tx_from_actions(
        &accounts[2],
        &accounts[2],
        vec![Action::Stake(Box::new(StakeAction {
            stake: TESTING_INIT_STAKE,
            public_key: on_chain_key,
        }))],
    );
    env.node_runner(0).run_tx(stake_tx, Duration::seconds(5));

    // The staked key takes effect after 2 epochs. Run through both epochs from node(2)'s
    // perspective so that node(2) definitely processes the first block of epoch 2, which
    // is when check_validator_key_on_new_head fires and detects the mismatch.
    env.node_runner(2).run_until_new_epoch();
    env.node_runner(2).run_until_new_epoch();
}

#[test]
#[cfg_attr(not(feature = "nightly"), ignore)]
fn test_ml_dsa_epoch_key_is_used_for_blocks_and_chunks() {
    use near_crypto::SecretKey;
    use near_primitives::validator_epoch_key::{
        EpochKeyAuthorization, ValidatorEpochKeyCommitment,
    };
    use near_primitives::version::PROTOCOL_VERSION;

    init_test_logger();

    let accounts = create_validator_ids(3);
    let rotating = &accounts[2];
    let ed25519 = Arc::new(InMemoryValidatorSigner::from_seed(
        rotating.clone(),
        KeyType::ED25519,
        "epoch_key",
    ));
    let identity = SecretKey::from_random(KeyType::MLDSA65);
    let validators = accounts[..2]
        .iter()
        .map(|account| AccountInfo {
            account_id: account.clone(),
            public_key: create_test_signer(account.as_str()).public_key(),
            amount: TESTING_INIT_STAKE,
        })
        .collect();
    let mut env = TestLoopBuilder::new()
        .validators_spec(ValidatorsSpec::raw(validators, 3, 3, 3))
        .add_non_validator_client(rotating)
        .add_user_account(rotating, TESTING_INIT_BALANCE)
        .epoch_length(20)
        .protocol_version(PROTOCOL_VERSION)
        .build();
    env.node_mut(2).client_actor().client.validator_signer.update(Some(Arc::clone(&ed25519)));

    let node = env.node(0);
    let epoch_manager = node.client().epoch_manager.clone();
    let next_epoch_id = node.head().next_epoch_id;
    let public_key = ed25519.public_key();
    let chain_id = env.shared_state.genesis.config.chain_id.clone();
    let digest =
        EpochKeyAuthorization::signing_hash(&chain_id, rotating, &next_epoch_id, &public_key);
    let tx = node.tx_from_actions(
        rotating,
        rotating,
        vec![Action::Stake(Box::new(StakeAction {
            stake: TESTING_INIT_STAKE,
            public_key: identity.public_key(),
        }))],
    );
    let commitment = ValidatorEpochKeyCommitment {
        account_id: rotating.clone(),
        public_key: public_key.clone(),
        authorization: EpochKeyAuthorization {
            staking_key: identity.public_key(),
            next_epoch_id,
            signature: identity.sign(digest.as_ref()),
        },
    };
    env.node_runner(0).run_tx(tx, Duration::seconds(5));
    let candidate = commitment.clone().into();
    env.node_runner(2).run_until(
        |node| {
            epoch_manager
                .accepts_epoch_key(&node.head().last_block_hash, &candidate)
                .unwrap_or(false)
        },
        Duration::seconds(10),
    );
    env.node_mut(2).client_actor().client.submit_epoch_key(commitment).unwrap();
    env.node_runner(0).run_until_new_epoch();
    assert_eq!(env.node(0).head().epoch_id, next_epoch_id);
    let target = env.node(0).head().next_epoch_id;
    let validator = epoch_manager.get_validator_by_account_id(&target, rotating).unwrap();
    assert_eq!(validator.public_key(), &public_key);
    assert!(validator.staking_key_hash().is_some());
    assert!(validator.authorization().is_none());

    let dir = env.shared_state.tempdir.path().join("prepared-keys");
    std::fs::create_dir(&dir).unwrap();
    env.node_mut(2).client_actor().client.config.validator_epoch_key_dir = Some(dir.clone());
    env.node_mut(2).client_actor().client.config.chain_id = chain_id.clone();

    // Renew in T+1 for T+3 without another Stake action.
    let second_signer =
        Arc::new(InMemoryValidatorSigner::from_random(rotating.clone(), KeyType::ED25519));
    let second_key = second_signer.public_key();
    let filename = near_primitives::validator_epoch_key::epoch_key_filename(
        &chain_id,
        rotating,
        validator.staking_key_hash().unwrap(),
        &target,
    );
    second_signer.write_to_file(&dir.join(filename)).unwrap();
    let digest = EpochKeyAuthorization::signing_hash(&chain_id, rotating, &target, &second_key);
    let renewal = ValidatorEpochKeyCommitment {
        account_id: rotating.clone(),
        public_key: second_key.clone(),
        authorization: EpochKeyAuthorization {
            staking_key: identity.public_key(),
            next_epoch_id: target,
            signature: identity.sign(digest.as_ref()),
        },
    };
    env.node_mut(2).client_actor().client.submit_epoch_key(renewal).unwrap();

    let mut signed_block = false;
    let mut signed_chunk = false;
    env.node_runner(0).run_until(
        |node| {
            let block = node.head_block();
            let header = block.header();
            if header.epoch_id() != &target {
                return false;
            }
            signed_block |= epoch_manager
                .get_block_producer_info(&target, header.height())
                .is_ok_and(|producer| producer.account_id() == rotating)
                && header.verify_block_producer(&public_key);
            signed_chunk |= block.chunks().iter_raw().any(|chunk| {
                chunk.height_included() == header.height()
                    && epoch_manager
                        .get_chunk_producer_info_from_prev_block(
                            chunk.prev_block_hash(),
                            chunk.shard_id(),
                        )
                        .is_ok_and(|producer| producer.account_id() == rotating)
                    && chunk.signature().verify(chunk.chunk_hash().as_ref(), &public_key)
            });
            signed_block && signed_chunk
        },
        Duration::seconds(100),
    );
    let following = env.node(0).head().next_epoch_id;
    let renewed = epoch_manager.get_validator_by_account_id(&following, rotating).unwrap();
    assert_eq!(renewed.public_key(), &second_key);
    assert_eq!(renewed.staking_key_hash(), validator.staking_key_hash());
    // The node loads the prepared signer automatically at the boundary.
    env.node_runner(0).run_until(
        |node| {
            let block = node.head_block();
            block.header().epoch_id() == &following
                && block.header().verify_block_producer(&second_key)
        },
        Duration::seconds(100),
    );
    // No renewal was submitted during T+2. Expire the enrollment even though
    // the operator has kept the most recent private key.
    let expired = env.node(0).head().next_epoch_id;
    assert!(epoch_manager.get_validator_by_account_id(&expired, rotating).is_err());
}
