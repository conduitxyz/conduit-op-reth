//! Consensus for Conduit OP chains: upstream [`OpBeaconConsensus`], plus the configured base fee
//! of a migrated legacy chain's first OP block.

use crate::chainspec::ConduitOpChainSpec;
use alloy_consensus::BlockHeader;
use alloy_eips::eip1559::BaseFeeParams;
use alloy_primitives::{B64, B256};
use op_alloy_consensus::{encode_holocene_extra_data, encode_jovian_extra_data};
use reth_chainspec::EthChainSpec;
use reth_consensus::{Consensus, ConsensusError, FullConsensus, HeaderValidator, ReceiptRootBloom};
use reth_node_builder::{
    BuilderContext, NodeTypes, components::ConsensusBuilder, node::FullNodeTypes,
};
use reth_optimism_chainspec::OpChainSpec;
use reth_optimism_consensus::OpBeaconConsensus;
use reth_optimism_forks::OpHardforks;
use reth_optimism_primitives::{OpBlock, OpBlockBody, OpPrimitives, OpReceipt};
use reth_primitives_traits::{RecoveredBlock, SealedBlock, SealedHeader};
use reth_provider::BlockExecutionResult;
use std::sync::Arc;

/// [`OpBeaconConsensus`] that accepts the configured base fee for the first OP block of a
/// migrated legacy chain.
///
/// That block's parent is the imported last legacy block, whose `extraData` is not an OP
/// encoding, so upstream derives no base fee for its child and rejects it with
/// [`ConsensusError::BaseFeeMissing`]. For that block only, upstream validates it against a
/// stand-in parent from which it derives the configured base fee; every check, and every other
/// block, is upstream's own.
#[derive(Debug, Clone)]
pub struct ConduitOpConsensus {
    inner: OpBeaconConsensus,
    chain_spec: Arc<ConduitOpChainSpec>,
}

impl ConduitOpConsensus {
    /// Creates the consensus for `chain_spec`.
    pub fn new(chain_spec: Arc<ConduitOpChainSpec>) -> Self {
        Self { inner: OpBeaconConsensus::new(chain_spec.inner.clone()), chain_spec }
    }

    /// `parent` with its base fee inputs replaced so that upstream derives `base_fee` for a child
    /// at `child_timestamp`, keeping its hash, number, timestamp and gas limit.
    ///
    /// The replacement parent used exactly its gas target (with no blob gas, which Jovian counts as
    /// usage), so EIP-1559 leaves its base fee unchanged. From Holocene the parameters come from
    /// `extraData`, so it is re-encoded with an elasticity of 1 (and a Jovian minimum base fee
    /// of 0); before Holocene they come from the chain spec. If upstream ever derives the base
    /// fee differently, it expects another value and rejects the block, so this fails closed.
    fn parent_deriving_base_fee(
        &self,
        parent: &SealedHeader,
        base_fee: u64,
        child_timestamp: u64,
    ) -> SealedHeader {
        let spec = &self.chain_spec.inner;
        let mut header = parent.header().clone();
        let params = if spec.is_holocene_active_at_timestamp(header.timestamp) {
            let params = BaseFeeParams::new(1, 1);
            header.extra_data = if spec.is_jovian_active_at_timestamp(header.timestamp) {
                encode_jovian_extra_data(B64::ZERO, params, 0)
            } else {
                encode_holocene_extra_data(B64::ZERO, params)
            }
            .expect("base fee params of 1 fit the extraData encoding");
            params
        } else {
            spec.base_fee_params_at_timestamp(child_timestamp)
        };
        header.base_fee_per_gas = Some(base_fee);
        // An elasticity of 0 leaves the base fee unchanged whatever the usage, as in alloy.
        header.gas_used =
            header.gas_limit.checked_div(params.elasticity_multiplier as u64).unwrap_or(0);
        header.blob_gas_used = header.blob_gas_used.map(|_| 0);
        SealedHeader::new(header, parent.hash())
    }
}

impl HeaderValidator for ConduitOpConsensus {
    fn validate_header(&self, header: &SealedHeader) -> Result<(), ConsensusError> {
        self.inner.validate_header(header)
    }

    fn validate_header_against_parent(
        &self,
        header: &SealedHeader,
        parent: &SealedHeader,
    ) -> Result<(), ConsensusError> {
        if let Some(base_fee) =
            self.chain_spec.legacy_migration_base_fee(parent.header(), header.timestamp())
        {
            let parent = self.parent_deriving_base_fee(parent, base_fee, header.timestamp());
            return self.inner.validate_header_against_parent(header, &parent);
        }
        self.inner.validate_header_against_parent(header, parent)
    }
}

impl Consensus<OpBlock> for ConduitOpConsensus {
    fn validate_body_against_header(
        &self,
        body: &OpBlockBody,
        header: &SealedHeader,
    ) -> Result<(), ConsensusError> {
        self.inner.validate_body_against_header(body, header)
    }

    fn validate_block_pre_execution(
        &self,
        block: &SealedBlock<OpBlock>,
    ) -> Result<(), ConsensusError> {
        self.inner.validate_block_pre_execution(block)
    }

    fn is_transient_error(&self, error: &ConsensusError) -> bool {
        self.inner.is_transient_error(error)
    }

    fn validate_block_pre_execution_with_tx_root(
        &self,
        block: &SealedBlock<OpBlock>,
        transaction_root: Option<reth_consensus::TransactionRoot>,
    ) -> Result<(), ConsensusError> {
        self.inner.validate_block_pre_execution_with_tx_root(block, transaction_root)
    }
}

impl FullConsensus<OpPrimitives> for ConduitOpConsensus {
    fn validate_block_post_execution(
        &self,
        block: &RecoveredBlock<OpBlock>,
        result: &BlockExecutionResult<OpReceipt>,
        receipt_root_bloom: Option<ReceiptRootBloom>,
        block_access_list_hash: Option<B256>,
    ) -> Result<(), ConsensusError> {
        self.inner.validate_block_post_execution(
            block,
            result,
            receipt_root_bloom,
            block_access_list_hash,
        )
    }
}

/// Consensus builder that produces [`ConduitOpConsensus`].
#[derive(Debug, Copy, Clone, Default)]
#[non_exhaustive]
pub struct ConduitOpConsensusBuilder;

impl<Node> ConsensusBuilder<Node> for ConduitOpConsensusBuilder
where
    Node: FullNodeTypes<Types: NodeTypes<ChainSpec = OpChainSpec, Primitives = OpPrimitives>>,
{
    type Consensus = Arc<ConduitOpConsensus>;

    async fn build_consensus(self, ctx: &BuilderContext<Node>) -> eyre::Result<Self::Consensus> {
        let chain_spec = Arc::new(ConduitOpChainSpec::new(ctx.chain_spec())?);
        Ok(Arc::new(ConduitOpConsensus::new(chain_spec)))
    }
}

#[cfg(test)]
mod tests {
    //! The saigon (Ronin -> OP) migration boundary, with the real header values. Its genesis
    //! activates every OP fork at timestamp 0, so the first OP block's parent (the imported last
    //! Ronin block, `extraData` = 32 zero bytes) is decoded as a Jovian header and fails upstream.
    use super::*;
    use crate::chainspec::ConduitOpChainSpecParser;
    use alloy_consensus::Header;
    use alloy_eips::{calc_next_block_base_fee, eip1559::BaseFeeParams};
    use alloy_primitives::{B64, Bytes, hex};
    use op_alloy_consensus::encode_jovian_extra_data;
    use reth_cli::chainspec::ChainSpecParser;

    const SAIGON_GENESIS: &str =
        include_str!(concat!(env!("CARGO_WORKSPACE_DIR"), "/tests/fixtures/saigon-genesis.json"));

    /// Saigon block 45,528,550, the last Ronin block.
    const LAST_LEGACY_BLOCK: u64 = 45_528_550;
    const PARENT_BASE_FEE: u64 = 0x3a35294400;
    const PARENT_GAS_USED: u64 = 319_087;
    const PARENT_GAS_LIMIT: u64 = 30_029_295;
    const PARENT_TIMESTAMP: u64 = 1_770_338_862;
    /// Saigon block 45,528,551, the first OP block: Jovian v1, denominator 250, elasticity 6,
    /// minimum base fee 1 gwei, base fee 0.
    const CHILD_EXTRA_DATA: [u8; 17] = hex!("01000000fa00000006000000003b9aca00");
    const CHILD_BASE_FEE: u64 = 0;

    /// The saigon genesis with `legacyMigration` set as given.
    fn saigon(migration: Option<(u64, u64)>) -> Arc<ConduitOpChainSpec> {
        saigon_with(|_| {}, migration)
    }

    /// [`saigon`] with `edit` applied to its config.
    fn saigon_with(
        edit: impl FnOnce(&mut serde_json::Map<String, serde_json::Value>),
        migration: Option<(u64, u64)>,
    ) -> Arc<ConduitOpChainSpec> {
        let mut genesis: serde_json::Value = serde_json::from_str(SAIGON_GENESIS).unwrap();
        edit(genesis["config"].as_object_mut().unwrap());
        let conduit = genesis["config"]["conduit"].as_object_mut().unwrap();
        if let Some((last_legacy_block, first_block_base_fee)) = migration {
            conduit.insert(
                "legacyMigration".into(),
                serde_json::json!({
                    "lastLegacyBlock": last_legacy_block,
                    "firstBlockBaseFee": first_block_base_fee
                }),
            );
        }
        let spec = ConduitOpChainSpecParser::parse(&genesis.to_string()).unwrap();
        Arc::new(ConduitOpChainSpec::new(spec).unwrap())
    }

    /// Removes the given fork times from a config.
    fn without(
        forks: &'static [&'static str],
    ) -> impl FnOnce(&mut serde_json::Map<String, serde_json::Value>) {
        move |config| {
            for fork in forks {
                config.remove(*fork);
            }
        }
    }

    fn legacy_parent() -> SealedHeader {
        SealedHeader::seal_slow(Header {
            number: LAST_LEGACY_BLOCK,
            timestamp: PARENT_TIMESTAMP,
            extra_data: Bytes::from(vec![0u8; 32]),
            base_fee_per_gas: Some(PARENT_BASE_FEE),
            gas_limit: PARENT_GAS_LIMIT,
            gas_used: PARENT_GAS_USED,
            ..Default::default()
        })
    }

    /// The first OP block on top of `parent` with the given base fee.
    fn op_child(parent: &SealedHeader, base_fee: u64) -> SealedHeader {
        SealedHeader::seal_slow(Header {
            number: parent.number + 1,
            parent_hash: parent.hash(),
            timestamp: parent.timestamp + 1,
            extra_data: Bytes::from_static(&CHILD_EXTRA_DATA),
            base_fee_per_gas: Some(base_fee),
            gas_limit: PARENT_GAS_LIMIT,
            blob_gas_used: Some(0),
            excess_blob_gas: Some(0),
            ..Default::default()
        })
    }

    fn validate(
        spec: Arc<ConduitOpChainSpec>,
        child: &SealedHeader,
        parent: &SealedHeader,
    ) -> Result<(), ConsensusError> {
        ConduitOpConsensus::new(spec).validate_header_against_parent(child, parent)
    }

    fn assert_base_fee_diff(result: Result<(), ConsensusError>, got: u64, expected: u64) {
        assert!(
            matches!(
                &result,
                Err(ConsensusError::BaseFeeDiff(diff)) if diff.got == got && diff.expected == expected
            ),
            "{result:?}"
        );
    }

    #[test]
    fn first_op_block_accepted_with_config() {
        let parent = legacy_parent();
        let child = op_child(&parent, CHILD_BASE_FEE);
        let spec = saigon(Some((LAST_LEGACY_BLOCK, CHILD_BASE_FEE)));
        // Upstream alone rejects it: this is the incident the config exists for.
        let upstream = OpBeaconConsensus::new(spec.inner.clone())
            .validate_header_against_parent(&child, &parent);
        assert!(matches!(upstream, Err(ConsensusError::BaseFeeMissing)), "{upstream:?}");
        validate(spec, &child, &parent).unwrap();
    }

    /// A nonzero configured base fee is accepted, and only it, whichever base fee rules apply to
    /// the parent: Jovian and Holocene read them from its `extraData`, earlier forks from the
    /// chain spec. Before Holocene upstream only lacks a base fee when the parent has none. Jovian
    /// counts blob gas as usage, so a parent with blob gas must not move the derived base fee.
    #[test]
    fn nonzero_base_fee_accepted_under_each_base_fee_rule() {
        const BASE_FEE: u64 = 7_000_000_000;
        let cases: [(&'static [&'static str], Option<u64>, Option<u64>); 4] = [
            (&[], Some(PARENT_BASE_FEE), None),
            (&[], Some(PARENT_BASE_FEE), Some(PARENT_GAS_LIMIT * 10)),
            (&["jovianTime"], Some(PARENT_BASE_FEE), None),
            (&["jovianTime", "isthmusTime", "holoceneTime"], None, None),
        ];
        for (forks, parent_base_fee, blob_gas_used) in cases {
            let parent = SealedHeader::seal_slow(Header {
                base_fee_per_gas: parent_base_fee,
                blob_gas_used,
                ..legacy_parent().unseal()
            });
            let spec = saigon_with(without(forks), Some((LAST_LEGACY_BLOCK, BASE_FEE)));
            let child = op_child(&parent, BASE_FEE);
            let upstream = OpBeaconConsensus::new(spec.inner.clone())
                .validate_header_against_parent(&child, &parent);
            assert!(
                matches!(upstream, Err(ConsensusError::BaseFeeMissing)),
                "without {forks:?}: {upstream:?}"
            );
            validate(spec.clone(), &child, &parent)
                .unwrap_or_else(|e| panic!("without {forks:?}: {e:?}"));
            for other in [BASE_FEE - 1, BASE_FEE + 1] {
                let result = validate(spec.clone(), &op_child(&parent, other), &parent);
                assert_base_fee_diff(result, other, BASE_FEE);
            }
        }
    }

    /// When London activates at the first OP block, upstream requires the initial base fee there,
    /// so the configured base fee does not apply: the builder and consensus agree on it.
    #[test]
    fn london_activation_block_keeps_initial_base_fee() {
        let spec = saigon_with(
            |config| {
                without(&["jovianTime", "isthmusTime", "holoceneTime"])(config);
                config.insert("londonBlock".into(), serde_json::json!(LAST_LEGACY_BLOCK + 1));
            },
            Some((LAST_LEGACY_BLOCK, 7_000_000_000)),
        );
        let parent =
            SealedHeader::seal_slow(Header { base_fee_per_gas: None, ..legacy_parent().unseal() });
        assert_eq!(spec.legacy_migration_base_fee(&parent, parent.timestamp + 1), None);
        let initial = alloy_eips::eip1559::INITIAL_BASE_FEE;
        validate(spec.clone(), &op_child(&parent, initial), &parent).unwrap();
        let result = validate(spec, &op_child(&parent, 7_000_000_000), &parent);
        assert_base_fee_diff(result, 7_000_000_000, initial);
    }

    #[test]
    fn first_op_block_rejected_without_config() {
        let parent = legacy_parent();
        let result = validate(saigon(None), &op_child(&parent, CHILD_BASE_FEE), &parent);
        assert!(matches!(result, Err(ConsensusError::BaseFeeMissing)), "{result:?}");
    }

    #[test]
    fn first_op_block_with_other_base_fee_rejected() {
        let parent = legacy_parent();
        // Computing from the parent with the chain config parameters gives a different value
        // from the real one, which is why the base fee is configured rather than derived.
        let computed = calc_next_block_base_fee(
            PARENT_GAS_USED,
            PARENT_GAS_LIMIT,
            PARENT_BASE_FEE,
            BaseFeeParams::new(250, 6),
        );
        assert_eq!(computed, 249_063_755_150);
        let spec = saigon(Some((LAST_LEGACY_BLOCK, CHILD_BASE_FEE)));
        for base_fee in [1, computed] {
            let result = validate(spec.clone(), &op_child(&parent, base_fee), &parent);
            assert_base_fee_diff(result, base_fee, CHILD_BASE_FEE);
        }
    }

    /// The other parent checks still run at the boundary.
    #[test]
    fn first_op_block_keeps_upstream_parent_checks() {
        let parent = legacy_parent();
        let spec = saigon(Some((LAST_LEGACY_BLOCK, CHILD_BASE_FEE)));
        let child = op_child(&parent, CHILD_BASE_FEE);

        let wrong_parent = SealedHeader::seal_slow(Header {
            parent_hash: B256::repeat_byte(1),
            ..child.clone().unseal()
        });
        let result = validate(spec.clone(), &wrong_parent, &parent);
        assert!(matches!(result, Err(ConsensusError::ParentHashMismatch(_))), "{result:?}");

        let not_after_parent = SealedHeader::seal_slow(Header {
            timestamp: PARENT_TIMESTAMP,
            ..child.clone().unseal()
        });
        let result = validate(spec.clone(), &not_after_parent, &parent);
        assert!(matches!(result, Err(ConsensusError::TimestampIsInPast { .. })), "{result:?}");

        let excess_blob_gas =
            SealedHeader::seal_slow(Header { excess_blob_gas: Some(1), ..child.unseal() });
        let result = validate(spec, &excess_blob_gas, &parent);
        assert!(matches!(result, Err(ConsensusError::ExcessBlobGasDiff { .. })), "{result:?}");
    }

    /// The configured base fee only applies to the child of the configured block.
    #[test]
    fn config_only_applies_at_configured_block() {
        let parent = legacy_parent();
        for configured in [LAST_LEGACY_BLOCK - 1, LAST_LEGACY_BLOCK + 1, 0] {
            let result = validate(
                saigon(Some((configured, 0))),
                &op_child(&parent, CHILD_BASE_FEE),
                &parent,
            );
            assert!(
                matches!(result, Err(ConsensusError::BaseFeeMissing)),
                "configured {configured}: {result:?}"
            );
        }
    }

    /// If the configured parent's `extraData` decodes, the upstream result wins.
    #[test]
    fn decodable_parent_at_configured_block_uses_upstream() {
        let min_base_fee = PARENT_BASE_FEE * 2;
        let parent = SealedHeader::seal_slow(Header {
            extra_data: encode_jovian_extra_data(
                B64::ZERO,
                BaseFeeParams::new(250, 6),
                min_base_fee,
            )
            .unwrap(),
            blob_gas_used: Some(0),
            ..legacy_parent().unseal()
        });
        let spec = saigon(Some((LAST_LEGACY_BLOCK, CHILD_BASE_FEE)));
        validate(spec.clone(), &op_child(&parent, min_base_fee), &parent).unwrap();
        let result = validate(spec, &op_child(&parent, CHILD_BASE_FEE), &parent);
        assert_base_fee_diff(result, CHILD_BASE_FEE, min_base_fee);
    }
}
