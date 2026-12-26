use crate::{
    chainspec::ConduitOpChainSpec, consensus::ConduitOpConsensusBuilder,
    evm::ConduitOpExecutorBuilder,
};
use reth_chainspec::ChainSpecProvider;
use reth_engine_local::LocalPayloadAttributesBuilder;
use reth_node_api::{
    AddOnsContext, FullNodeComponents, NodeAddOns, PayloadAttributesBuilder, PayloadTypes,
};
use reth_node_builder::{
    DebugNode, Node, NodeAdapter, NodeComponentsBuilder, NodeTypes,
    components::ComponentsBuilder,
    node::FullNodeTypes,
    rpc::{
        BasicEngineValidatorBuilder, EngineValidatorAddOn, EngineValidatorBuilder, EthApiBuilder,
        RethRpcAddOns, RpcHandle, RpcHooks, RpcModuleContainer,
    },
};
use reth_node_core::args::RpcStateCacheArgs;
use reth_optimism_evm::{ConfigurePostExecEvm, OpNextBlockEnvAttributes};
use reth_optimism_forks::{OpHardfork, OpHardforks};
use reth_optimism_node::{
    DerivedPayloadServiceBuilder, OpEngineTypes, OpNode, OpPayloadServiceBuilder, OpStorage,
    args::RollupArgs,
    maintain_chain_head_metrics,
    node::{OpAddOns, OpEngineValidatorBuilder, OpNetworkBuilder, OpNodeTypes, OpPoolBuilder},
};
use reth_optimism_payload_builder::OpPayloadAttrs;
use reth_optimism_primitives::{OpPrimitives, OpTransactionSigned};
use reth_optimism_rpc::{
    SequencerClient,
    eth::{
        OpEthApiBuilder,
        capabilities::{OpEthCapabilities, OpEthCapabilitiesApiServer},
        ext::OpEthExtApi,
    },
    historical::{HistoricalRpc, HistoricalRpcClient},
    miner::{MinerApiExtServer, OpMinerExtApi},
    sdm_admin::{OpSdmAdminApi, SdmAdminApiServer},
    witness::{DebugExecutionWitnessApiServer, OpDebugPostExecApiServer, OpDebugWitnessApi},
};
use reth_optimism_txpool::OpPooledTx;
use reth_primitives_traits::SealedHeader;
use reth_provider::CanonStateSubscriptions;
use reth_rpc_api::{
    DebugApiServer, EthConfigApiServer, L2EthApiExtServer, eth::helpers::config::EthConfigHandler,
};
use reth_rpc_builder::{TransportRpcModules, auth::AuthRpcModule};
use reth_rpc_server_types::RethRpcModule;
use reth_transaction_pool::TransactionPool;
use std::sync::Arc;
use tracing::{debug, info};

/// Type configuration for the ConduitOp OP Stack node.
///
/// Runs upstream's [`OpNode`] with Conduit's EVM (state overrides, EVM limits), Conduit's
/// consensus (legacy migration boundary) and Conduit's historical RPC cutoff.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ConduitOpNode {
    /// Upstream node, which owns the rollup arguments and the payload builder's shared config.
    pub inner: OpNode,
    /// CLI historical RPC cutoff, taking precedence over genesis `conduit.migrationBlock`.
    pub historical_rpc_block: Option<u64>,
}

impl Default for ConduitOpNode {
    fn default() -> Self {
        Self::new(RollupArgs::default())
    }
}

impl ConduitOpNode {
    /// Creates a new instance of the ConduitOp node type.
    pub fn new(args: RollupArgs) -> Self {
        Self { inner: OpNode::new(args), historical_rpc_block: None }
    }

    /// The rollup arguments.
    pub const fn args(&self) -> &RollupArgs {
        &self.inner.args
    }

    /// Mutable rollup arguments. Set them before building components or add-ons.
    pub const fn args_mut(&mut self) -> &mut RollupArgs {
        &mut self.inner.args
    }
}

impl NodeTypes for ConduitOpNode {
    type Primitives = OpPrimitives;
    type ChainSpec = reth_optimism_chainspec::OpChainSpec;
    type Storage = OpStorage;
    type Payload = OpEngineTypes;
}

/// Upstream's stock components, with Conduit's executor and consensus.
pub type ConduitOpComponentsBuilder<N> = ComponentsBuilder<
    N,
    OpPoolBuilder,
    DerivedPayloadServiceBuilder<OpPayloadServiceBuilder>,
    OpNetworkBuilder,
    ConduitOpExecutorBuilder,
    ConduitOpConsensusBuilder,
>;

impl<N> Node<N> for ConduitOpNode
where
    N: FullNodeTypes<Types: OpNodeTypes>,
{
    type ComponentsBuilder = ConduitOpComponentsBuilder<N>;

    type AddOns = ConduitOpAddOns<
        NodeAdapter<N, <Self::ComponentsBuilder as NodeComponentsBuilder<N>>::Components>,
    >;

    fn components_builder(&self) -> Self::ComponentsBuilder {
        self.inner
            .components()
            .executor(ConduitOpExecutorBuilder)
            .consensus(ConduitOpConsensusBuilder::default())
    }

    fn add_ons(&self) -> Self::AddOns {
        ConduitOpAddOns {
            inner: self.inner.add_ons_builder().build(),
            historical_rpc_block: self.historical_rpc_block,
            enable_tx_conditional: self.inner.args.enable_tx_conditional,
        }
    }
}

/// Upstream's [`OpAddOns`], launched with Conduit's historical RPC cutoff.
pub struct ConduitOpAddOns<N: FullNodeComponents>
where
    OpEthApiBuilder: EthApiBuilder<N>,
{
    inner: OpAddOns<N>,
    historical_rpc_block: Option<u64>,
    /// Mirrors upstream's private `OpAddOns::enable_tx_conditional`, set from the same argument.
    enable_tx_conditional: bool,
}

/// RPC methods an OP node does not serve, on any transport.
///
/// UPSTREAM-MIRROR(copy): optimism@op-reth/v2.11.0 `reth_optimism_node::node::UNSERVED_RPC_METHODS`
const UNSERVED_RPC_METHODS: &[&str] = &[
    "eth_getMultiProof",
    "eth_getBlockAccessListByBlockHash",
    "eth_getBlockAccessListByBlockNumber",
    "eth_getBlockAccessList",
    "eth_getBlockAccessListRaw",
    "debug_getRawBlockAccessList",
];

/// Rejects the RPC cache options that compute EIP-7928 block access lists by re-executing blocks.
///
/// UPSTREAM-MIRROR(copy): optimism@op-reth/v2.11.0
/// `reth_optimism_node::node::ensure_no_computed_bals`
fn ensure_no_computed_bals(cache: &RpcStateCacheArgs) -> eyre::Result<()> {
    eyre::ensure!(
        cache.prewarm_bals.is_none(),
        "--rpc-cache.prewarm-bals is not supported on OP chains: OP blocks carry no EIP-7928 block access lists"
    );
    eyre::ensure!(
        !cache.cache_computed_bals,
        "--rpc-cache.cache-computed-bals is not supported on OP chains: OP blocks carry no EIP-7928 block access lists"
    );
    Ok(())
}

/// Removes [`UNSERVED_RPC_METHODS`] from the http/ws/ipc modules and from the auth module.
///
/// UPSTREAM-MIRROR(copy): optimism@op-reth/v2.11.0
/// `reth_optimism_node::node::remove_unserved_rpc_methods`
fn remove_unserved_rpc_methods(modules: &mut TransportRpcModules, auth_module: &mut AuthRpcModule) {
    for &method in UNSERVED_RPC_METHODS {
        modules.remove_method_from_configured(method);
        auth_module.remove_auth_method(method);
    }
}

impl<N> NodeAddOns<N> for ConduitOpAddOns<N>
where
    N: FullNodeComponents<
            Types: OpNodeTypes,
            Evm: ConfigurePostExecEvm<
                Primitives = OpPrimitives,
                NextBlockEnvCtx = OpNextBlockEnvAttributes,
            >,
            Pool: TransactionPool<Transaction: OpPooledTx<Consensus = OpTransactionSigned>>,
        >,
    OpEthApiBuilder: EthApiBuilder<N>,
    BasicEngineValidatorBuilder<OpEngineValidatorBuilder>: EngineValidatorBuilder<N>,
{
    type Handle = RpcHandle<N, <OpEthApiBuilder as EthApiBuilder<N>>::EthApi>;

    /// UPSTREAM-MIRROR(copy): optimism@op-reth/v2.11.0
    /// `<reth_optimism_node::node::OpAddOns as NodeAddOns>::launch_add_ons`
    ///
    /// Upstream hard-codes the historical RPC cutoff, and `OpAddOns::rpc_add_ons` is fixed to the
    /// `Identity` middleware type, so a layer added before delegating does not fit back into
    /// `OpAddOns`. The one divergence: the historical RPC cutoff is `--rollup.historicalrpc.block`,
    /// else genesis `conduit.migrationBlock`, else Bedrock (upstream's only choice).
    /// `eth_capabilities` still reports Bedrock as the oldest block, as upstream does. Diff
    /// against upstream on every op-reth bump.
    async fn launch_add_ons(self, ctx: AddOnsContext<'_, N>) -> eyre::Result<Self::Handle> {
        ensure_no_computed_bals(&ctx.config.rpc.rpc_state_cache)?;

        let Self { inner, historical_rpc_block, enable_tx_conditional } = self;
        let OpAddOns {
            rpc_add_ons,
            da_config,
            gas_limit_config,
            operator_sdm_opt_in,
            sequencer_url,
            sequencer_headers,
            historical_rpc,
            ..
        } = inner;
        // Publish gas and fee metrics for the canonical head.
        ctx.node.task_executor().spawn_critical_task(
            "op chain head metrics",
            maintain_chain_head_metrics(ctx.node.provider().canonical_state_stream()),
        );

        let eth_config =
            EthConfigHandler::new(ctx.node.provider().clone(), ctx.node.evm_config().clone());

        let bedrock_block = ctx
            .node
            .provider()
            .chain_spec()
            .op_fork_activation(OpHardfork::Bedrock)
            .block_number()
            .unwrap_or_default();

        // Conduit: an explicit CLI cutoff requires an endpoint; a genesis cutoff only applies
        // when one is configured. An explicit cutoff installs the layer even at 0, so unknown
        // transaction hashes are still looked up in history; upstream's Bedrock default does not.
        let conduit_spec = ConduitOpChainSpec::new(ctx.node.provider().chain_spec())?;
        let explicit_cutoff = match (historical_rpc_block, &historical_rpc) {
            (Some(_), None) => {
                eyre::bail!("--rollup.historicalrpc.block requires --rollup.historicalrpc");
            }
            (Some(block), Some(_)) => Some(block),
            (None, _) => conduit_spec.migration_block,
        };
        let cutoff = explicit_cutoff.unwrap_or(bedrock_block);

        let maybe_historical_rpc = match historical_rpc {
            Some(historical_rpc) if explicit_cutoff.is_some() || cutoff > 0 => {
                info!(target: "reth::cli", %cutoff, ?historical_rpc, "Using historical RPC endpoint");
                let provider = ctx.node.provider().clone();
                let client = HistoricalRpcClient::new(&historical_rpc)?;
                Some(HistoricalRpc::new(provider, client, cutoff))
            }
            _ => None,
        };

        let rpc_add_ons = rpc_add_ons.option_layer_rpc_middleware(maybe_historical_rpc);

        let builder = reth_optimism_payload_builder::OpPayloadBuilder::new(
            ctx.node.pool().clone(),
            ctx.node.provider().clone(),
            ctx.node.evm_config().clone(),
        );
        // install additional OP specific rpc methods
        let debug_ext = OpDebugWitnessApi::new(
            ctx.node.provider().clone(),
            ctx.node.task_executor().clone(),
            builder,
            ctx.node.evm_config().clone(),
        );
        let miner_ext = OpMinerExtApi::new(da_config, gas_limit_config);

        let sdm_admin_ext =
            OpSdmAdminApi::new(operator_sdm_opt_in, ctx.node.provider().chain_spec());

        let sequencer_client = if let Some(url) = sequencer_url {
            Some(SequencerClient::new_with_headers(url, sequencer_headers).await?)
        } else {
            None
        };

        let tx_conditional_ext: OpEthExtApi<N::Pool, N::Provider> = OpEthExtApi::new(
            sequencer_client,
            ctx.node.pool().clone(),
            ctx.node.provider().clone(),
        );

        rpc_add_ons
            .launch_add_ons_with(ctx, move |container| {
                let RpcModuleContainer { modules, auth_module, registry } = container;

                modules.merge_if_module_configured(RethRpcModule::Eth, eth_config.into_rpc())?;
                // replaces upstream's `eth_capabilities`
                modules.add_or_replace_if_module_configured(
                    RethRpcModule::Eth,
                    OpEthCapabilities::new(registry.eth_api().clone(), bedrock_block).into_rpc(),
                )?;

                debug!(target: "reth::cli", "Installing debug payload witness rpc endpoint");
                modules.merge_if_module_configured(
                    RethRpcModule::Debug,
                    DebugExecutionWitnessApiServer::into_rpc(debug_ext.clone()),
                )?;
                modules.merge_if_module_configured(
                    RethRpcModule::Debug,
                    OpDebugPostExecApiServer::into_rpc(debug_ext.clone()),
                )?;

                // extend the miner namespace if configured in the regular http server
                modules.add_or_replace_if_module_configured(
                    RethRpcModule::Miner,
                    miner_ext.clone().into_rpc(),
                )?;

                // install the miner extension in the authenticated if configured
                if modules.module_config().contains_any(&RethRpcModule::Miner) {
                    debug!(target: "reth::cli", "Installing miner DA rpc endpoint");
                    auth_module.merge_auth_methods(miner_ext.into_rpc())?;
                }

                modules.add_or_replace_if_module_configured(
                    RethRpcModule::Admin,
                    sdm_admin_ext.clone().into_rpc(),
                )?;
                if modules.module_config().contains_any(&RethRpcModule::Admin) {
                    debug!(target: "reth::cli", "Installing admin SDM opt-in rpc endpoint");
                    auth_module.merge_auth_methods(sdm_admin_ext.into_rpc())?;
                }

                // install the debug namespace in the authenticated if configured
                if modules.module_config().contains_any(&RethRpcModule::Debug) {
                    debug!(target: "reth::cli", "Installing debug rpc endpoint");
                    auth_module.merge_auth_methods(registry.debug_api().into_rpc())?;
                }

                if enable_tx_conditional {
                    // extend the eth namespace if configured in the regular http server
                    modules.merge_if_module_configured(
                        RethRpcModule::Eth,
                        tx_conditional_ext.into_rpc(),
                    )?;
                }

                // Runs before the `extend_rpc_modules` hooks, so a method an override there
                // re-declares — see `reth_optimism_rpc::eth::proofs::EthApiOverride` — is put
                // back and stays served.
                remove_unserved_rpc_methods(modules, auth_module);

                Ok(())
            })
            .await
    }
}

impl<N> RethRpcAddOns<N> for ConduitOpAddOns<N>
where
    N: FullNodeComponents,
    OpEthApiBuilder: EthApiBuilder<N>,
    OpAddOns<N>: RethRpcAddOns<N, EthApi = <OpEthApiBuilder as EthApiBuilder<N>>::EthApi>,
    Self: NodeAddOns<N, Handle = RpcHandle<N, <OpEthApiBuilder as EthApiBuilder<N>>::EthApi>>,
{
    type EthApi = <OpEthApiBuilder as EthApiBuilder<N>>::EthApi;

    fn hooks_mut(&mut self) -> &mut RpcHooks<N, Self::EthApi> {
        self.inner.hooks_mut()
    }
}

impl<N: FullNodeComponents> EngineValidatorAddOn<N> for ConduitOpAddOns<N>
where
    OpEthApiBuilder: EthApiBuilder<N>,
    OpAddOns<N>: EngineValidatorAddOn<N>,
{
    type ValidatorBuilder = <OpAddOns<N> as EngineValidatorAddOn<N>>::ValidatorBuilder;

    fn engine_validator_builder(&self) -> Self::ValidatorBuilder {
        self.inner.engine_validator_builder()
    }
}

impl<N> DebugNode<N> for ConduitOpNode
where
    N: FullNodeComponents<Types = Self>,
{
    type RpcBlock = alloy_rpc_types_eth::Block<op_alloy_consensus::OpTxEnvelope>;

    fn rpc_to_primitive_block(rpc_block: Self::RpcBlock) -> reth_node_api::BlockTy<Self> {
        rpc_block.into_consensus()
    }

    fn local_payload_attributes_builder(
        chain_spec: &Self::ChainSpec,
    ) -> impl PayloadAttributesBuilder<<Self::Payload as PayloadTypes>::PayloadAttributes> {
        let inner = LocalPayloadAttributesBuilder::new(Arc::new(chain_spec.clone()));
        // This allows us to run --dev mode. Fixed in upstream https://github.com/paradigmxyz/reth/pull/21855/changes
        move |parent: SealedHeader| {
            // L1-info deposit system transaction, injected as tx[0] of every dev block.
            // Without it op-reth's `extract_l1_info` has no L1 block info to parse, so
            // `eth_getTransactionReceipt` fails with "invalid l1 block info transaction
            // calldata in the L2 block". OP Mainnet transaction at index 0 in block
            // 124665056; matches upstream `OpLocalPayloadAttributesBuilder`.
            const TX_SET_L1_BLOCK: [u8; 251] = alloy_primitives::hex!(
                "7ef8f8a0683079df94aa5b9cf86687d739a60a9b4f0835e520ec4d664e2e415dca17a6df94deaddeaddeaddeaddeaddeaddeaddeaddead00019442000000000000000000000000000000000000158080830f424080b8a4440a5e200000146b000f79c500000000000000040000000066d052e700000000013ad8a3000000000000000000000000000000000000000000000000000000003ef1278700000000000000000000000000000000000000000000000000000000000000012fdf87b89884a61e74b322bbcf60386f543bfae7827725efaaf0ab1de2294a590000000000000000000000006887246668a3b87f54deb3b94ba47a6f63f32985"
            );

            let mut attrs = op_alloy_rpc_types_engine::OpPayloadAttributes {
                payload_attributes: inner.build(&parent),
                transactions: Some(vec![TX_SET_L1_BLOCK.into()]),
                no_tx_pool: None,
                gas_limit: None,
                eip_1559_params: None,
                min_base_fee: None,
            };

            // Encode default OP EIP-1559 params: denominator=50, elasticity=6
            attrs.eip_1559_params = Some(alloy_primitives::B64::from_slice(&[
                0, 0, 0, 50, // denominator
                0, 0, 0, 6, // elasticity
            ]));
            attrs.min_base_fee = Some(0);
            OpPayloadAttrs(attrs)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_eips::{Decodable2718, Encodable2718};
    use alloy_primitives::{Address, B256, Bytes, TxKind, U256};
    use op_alloy_consensus::TxDeposit;
    use op_alloy_rpc_types_engine::{OpPayloadAttributes, flashblock::OpFlashblockPayload};
    use reth_optimism_payload_builder::OpPayloadBuilderAttributes;
    use reth_primitives_traits::NodePrimitives;

    type Tx = <<ConduitOpNode as NodeTypes>::Primitives as NodePrimitives>::SignedTx;

    fn deposit() -> TxDeposit {
        TxDeposit {
            source_hash: B256::with_last_byte(2),
            from: Address::repeat_byte(0x42),
            to: TxKind::Call(Address::repeat_byte(0x43)),
            mint: U256::from(u128::MAX),
            value: U256::from(1_000_000_000_000_000_000u128),
            gas_limit: 50_000,
            is_system_transaction: false,
            input: Bytes::from_static(&[0x12, 0x34]),
        }
    }

    /// Untyped dispatch must not infer a deposit from its RLP fields. Use the node's
    /// actual signed transaction type for both EIP-2718 and network decoding.
    #[test]
    fn deposit_decoders_require_type_prefix() {
        let deposit = deposit();
        let canonical = deposit.encoded_2718();
        assert_eq!(canonical[0], 0x7e);
        assert_eq!(TxDeposit::decode_2718_exact(&canonical).unwrap(), deposit);
        let decoded = Tx::decode_2718_exact(&canonical).unwrap();
        assert!(decoded.is_deposit());
        assert_eq!(decoded.encoded_2718(), canonical);

        let mut network = Vec::new();
        deposit.network_encode(&mut network);
        let mut input = network.as_slice();
        assert_eq!(Tx::network_decode(&mut input).unwrap().encoded_2718(), canonical);
        assert!(input.is_empty());

        let bare = &canonical[1..];
        assert!(bare[0] >= 0xc0, "fixture must be an untyped RLP list");
        let decoded = Tx::decode_2718_exact(bare);
        assert!(decoded.is_err(), "bare deposit body was accepted: {decoded:?}");
        assert!(Tx::network_decode(&mut &bare[..]).is_err());
        assert!(TxDeposit::decode_2718_exact(bare).is_err());
    }

    #[test]
    fn payloads_and_flashblocks_reject_unprefixed_deposits() {
        let canonical = deposit().encoded_2718();
        let bare = canonical[1..].to_vec();
        let mut trailing = canonical.clone();
        trailing.push(0);

        for (encoded, valid) in [(canonical, true), (bare, false), (trailing, false)] {
            let bytes = Bytes::from(encoded);
            let attrs = OpPayloadAttributes {
                transactions: Some(vec![bytes.clone()]),
                ..Default::default()
            };
            let decoded = attrs.decoded_transactions().next().unwrap();
            assert_eq!(decoded.is_ok(), valid, "attributes: {bytes}");
            let built = OpPayloadBuilderAttributes::try_new(B256::ZERO, attrs, 3);
            assert_eq!(built.is_ok(), valid, "builder: {bytes}");

            let mut flashblock = OpFlashblockPayload::default();
            flashblock.diff.transactions = vec![bytes.clone()];
            let streamed = flashblock.decoded_transaction::<Tx>().next().unwrap();
            assert_eq!(streamed.is_ok(), valid, "flashblock: {bytes}");
            let recovered = flashblock.recover_transactions::<Tx>().next().unwrap();
            assert_eq!(recovered.is_ok(), valid, "flashblock recovery: {bytes}");
            if valid {
                assert_eq!(decoded.unwrap().encoded_2718().as_slice(), bytes.as_ref());
                assert_eq!(streamed.unwrap().encoded_2718().as_slice(), bytes.as_ref());
                let built = built.unwrap();
                assert_eq!(built.transactions.len(), 1);
                assert_eq!(built.transactions[0].value().encoded_2718().as_slice(), bytes.as_ref());
            }
        }
    }
}
