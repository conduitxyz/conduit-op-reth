use crate::e2e::{launch_test_node, parse_chain_spec};
use alloy_rpc_types_engine::PayloadStatusEnum;
use conduit_op_reth_node::node::ConduitOpNode;
use reth_node_api::PayloadTypes;
use reth_node_builder::NodeTypes;
use reth_payload_primitives::BuiltPayload;

/// Ensures the saigon genesis fixture (with lowercase `extradata`) is rejected by
/// `engine_newPayload`.
#[tokio::test]
async fn test_saigon_genesis_invalid_for_new_payload() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();

    let genesis_json = super::BASE_GENESIS;
    let chain_spec = parse_chain_spec(genesis_json);

    // Build a payload on a producer so we get a fully-formed block for block 1.
    let (_tasks_producer, mut producer) = launch_test_node!(chain_spec.clone());
    let (_tasks_receiver, receiver) = launch_test_node!(chain_spec);
    let payload = producer.new_payload().await?;

    type Payload = <ConduitOpNode as NodeTypes>::Payload;
    let status = receiver
        .inner
        .add_ons_handle
        .beacon_engine_handle
        .new_payload(Payload::block_to_payload(
            payload.block().clone(),
            payload.block_access_list().cloned(),
        ))
        .await?;

    match status.status {
        PayloadStatusEnum::Invalid { validation_error } => {
            assert!(
                validation_error.contains("base fee missing"),
                "expected base fee missing, got: {validation_error}"
            );
        }
        other => {
            eyre::bail!("expected INVALID status, got {other:?}");
        }
    }

    Ok(())
}

/// With the genesis configured as the last legacy block, block 1 is built with the configured
/// base fee, which upstream alone cannot derive, and `engine_newPayload` accepts it: the payload
/// builder and consensus both apply Conduit's legacy migration rule.
#[tokio::test]
async fn test_saigon_genesis_as_legacy_parent_valid_for_new_payload() -> eyre::Result<()> {
    reth_tracing::init_test_tracing();

    const BASE_FEE: u64 = 7_000_000_000;
    let mut genesis: serde_json::Value = serde_json::from_str(super::BASE_GENESIS)?;
    genesis["config"]["conduit"]["legacyMigration"] =
        serde_json::json!({ "lastLegacyBlock": 0, "firstBlockBaseFee": BASE_FEE });
    let chain_spec = parse_chain_spec(&genesis.to_string());

    let (_tasks_producer, mut producer) = launch_test_node!(chain_spec.clone());
    let (_tasks_receiver, receiver) = launch_test_node!(chain_spec);
    let payload = producer.new_payload().await?;
    assert_eq!(payload.block().base_fee_per_gas, Some(BASE_FEE));

    type Payload = <ConduitOpNode as NodeTypes>::Payload;
    let status = receiver
        .inner
        .add_ons_handle
        .beacon_engine_handle
        .new_payload(Payload::block_to_payload(
            payload.block().clone(),
            payload.block_access_list().cloned(),
        ))
        .await?;

    assert_eq!(status.status, PayloadStatusEnum::Valid, "{status:?}");
    Ok(())
}
