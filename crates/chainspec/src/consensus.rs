//! Consensus for Conduit chains: op-reth's [`OpBeaconConsensus`] plus Conduit's chain spec rules.

use crate::chainspec::ConduitOpChainSpec;
use alloy_consensus::BlockHeader;
use alloy_primitives::B256;
use reth_consensus::{Consensus, ConsensusError, FullConsensus, HeaderValidator, ReceiptRootBloom};
use reth_consensus_common::validation::{
    validate_against_parent_eip1559_base_fee, validate_against_parent_hash_number,
    validate_against_parent_timestamp,
};
use reth_execution_types::BlockExecutionResult;
use reth_optimism_chainspec::OpChainSpec;
use reth_optimism_consensus::OpBeaconConsensus;
use reth_optimism_forks::OpHardforks;
use reth_optimism_primitives::{OpBlock, OpBlockBody, OpPrimitives, OpReceipt};
use reth_primitives_traits::{GotExpected, RecoveredBlock, SealedBlock, SealedHeader};
use std::sync::Arc;

/// Validates blocks with [`OpBeaconConsensus`], except where a Conduit chain spec rule changes
/// the result.
///
/// op-reth's consensus only accepts [`OpChainSpec`], which cannot carry Conduit's rules. The
/// only rule that affects consensus is the configured base fee of a migrated legacy chain's first
/// OP block (`EthChainSpec::next_block_base_fee` on [`ConduitOpChainSpec`]); every other check is
/// upstream's.
#[derive(Debug, Clone)]
pub struct ConduitOpConsensus {
    inner: OpBeaconConsensus,
    spec: Arc<ConduitOpChainSpec>,
}

impl ConduitOpConsensus {
    /// Creates the consensus for a spec returned by
    /// [`ConduitOpChainSpecParser`](crate::chainspec::ConduitOpChainSpecParser).
    pub fn new(chain_spec: Arc<OpChainSpec>) -> eyre::Result<Self> {
        let spec = Arc::new(ConduitOpChainSpec::from_op_chain_spec(&chain_spec)?);
        Ok(Self { inner: OpBeaconConsensus::new(chain_spec), spec })
    }

    /// Whether `parent` is the last legacy block of a migrated chain.
    fn is_legacy_migration_parent(&self, parent: &SealedHeader) -> bool {
        self.spec.legacy_migration.is_some_and(|m| m.last_legacy_block == parent.number())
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
        if !self.is_legacy_migration_parent(parent) {
            return self.inner.validate_header_against_parent(header, parent);
        }
        validate_header_against_parent(&self.spec, header, parent)
    }
}

/// UPSTREAM-MIRROR(copy): op-reth/v2.11.0
/// `reth_optimism_consensus::OpBeaconConsensus::validate_header_against_parent`
///
/// Upstream's checks, run with [`ConduitOpChainSpec`] so the base fee check uses its
/// `next_block_base_fee`. Only used for the first OP block of a migrated legacy chain.
fn validate_header_against_parent(
    chain_spec: &ConduitOpChainSpec,
    header: &SealedHeader,
    parent: &SealedHeader,
) -> Result<(), ConsensusError> {
    validate_against_parent_hash_number(header.header(), parent)?;

    if chain_spec.is_bedrock_active_at_block(header.number()) {
        validate_against_parent_timestamp(header.header(), parent.header())?;
    }

    validate_against_parent_eip1559_base_fee(header.header(), parent.header(), chain_spec)?;

    // In the op-stack, the excess blob gas is always 0 for all blocks after ecotone. The blob gas
    // used and the excess blob gas should both be set after ecotone. After Jovian, the blob gas
    // used contains the current DA footprint.
    if chain_spec.is_ecotone_active_at_timestamp(header.timestamp()) {
        let blob_gas_used = header.blob_gas_used().ok_or(ConsensusError::BlobGasUsedMissing)?;

        // Before Jovian and after ecotone, the blob gas used should be 0.
        if !chain_spec.is_jovian_active_at_timestamp(header.timestamp()) && blob_gas_used != 0 {
            return Err(ConsensusError::BlobGasUsedDiff(GotExpected {
                got: blob_gas_used,
                expected: 0,
            }));
        }

        let excess_blob_gas =
            header.excess_blob_gas().ok_or(ConsensusError::ExcessBlobGasMissing)?;
        if excess_blob_gas != 0 {
            return Err(ConsensusError::ExcessBlobGasDiff {
                diff: GotExpected { got: excess_blob_gas, expected: 0 },
                parent_excess_blob_gas: parent.excess_blob_gas().unwrap_or(0),
                parent_blob_gas_used: parent.blob_gas_used().unwrap_or(0),
            });
        }
    }

    Ok(())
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
