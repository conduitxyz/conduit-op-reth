//! RPC add-ons for Conduit nodes.
//!
//! op-reth's `OpAddOns` fixes its Engine API and RPC middleware, and installs its own historical
//! RPC layer with a Bedrock cutoff. [`ConduitOpAddOns`] launches the same RPC stack with two
//! changes: a historical RPC cutoff from `--rollup.historicalrpc.block` or the genesis
//! `conduit.migrationBlock`, and a replaceable Engine API builder, which conduit-op-rbuilder uses
//! for its own Engine API.

use crate::chainspec::ConduitOpChainSpec;
use reth_node_api::{AddOnsContext, FullNodeComponents, NodeAddOns};
use reth_node_builder::rpc::{
    BasicEngineValidatorBuilder, EngineApiBuilder, EngineValidatorAddOn, EngineValidatorBuilder,
    EthApiBuilder, RethRpcAddOns, RpcAddOns, RpcHandle, RpcHooks,
};
use reth_node_core::args::RpcStateCacheArgs;
use reth_optimism_chainspec::OpHardfork;
use reth_optimism_evm::{ConfigurePostExecEvm, OpNextBlockEnvAttributes};
use reth_optimism_forks::OpHardforks;
use reth_optimism_node::{
    OpEngineApiBuilder, OpNodeTypes, maintain_chain_head_metrics,
    node::{OpAddOns, OpEngineValidatorBuilder},
};
use reth_optimism_payload_builder::config::{OpDAConfig, OpGasLimitConfig, OperatorSdmOptIn};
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
use reth_provider::{CanonStateSubscriptions, ChainSpecProvider};
use reth_rpc_api::{
    DebugApiServer, EthConfigApiServer, L2EthApiExtServer, eth::helpers::config::EthConfigHandler,
};
use reth_rpc_builder::{TransportRpcModules, auth::AuthRpcModule};
use reth_rpc_server_types::RethRpcModule;
use reth_transaction_pool::TransactionPool;
use tracing::{debug, info};

/// The RPC add-ons [`ConduitOpAddOns`] launches, with Engine API builder `EB`.
pub type ConduitOpRpcAddOns<N, EB> = RpcAddOns<
    N,
    OpEthApiBuilder,
    OpEngineValidatorBuilder,
    EB,
    BasicEngineValidatorBuilder<OpEngineValidatorBuilder>,
>;

/// op-reth's RPC add-ons with Conduit's historical RPC cutoff and a replaceable Engine API.
#[derive(Debug)]
pub struct ConduitOpAddOns<N, EB = OpEngineApiBuilder>
where
    N: FullNodeComponents,
    OpEthApiBuilder: EthApiBuilder<N>,
{
    rpc_add_ons: ConduitOpRpcAddOns<N, EB>,
    da_config: OpDAConfig,
    gas_limit_config: OpGasLimitConfig,
    operator_sdm_opt_in: OperatorSdmOptIn,
    sequencer_url: Option<String>,
    sequencer_headers: Vec<String>,
    historical_rpc: Option<String>,
    enable_tx_conditional: bool,
    /// CLI historical RPC cutoff, taking precedence over genesis `conduit.migrationBlock`.
    historical_rpc_block: Option<u64>,
}

impl<N> ConduitOpAddOns<N>
where
    N: FullNodeComponents,
    OpEthApiBuilder: EthApiBuilder<N>,
{
    /// Takes over the configuration of op-reth's add-ons.
    ///
    /// `enable_tx_conditional` must be the value given to the `OpAddOnsBuilder`, which keeps it
    /// private.
    pub fn new(
        add_ons: OpAddOns<N>,
        enable_tx_conditional: bool,
        historical_rpc_block: Option<u64>,
    ) -> Self {
        let OpAddOns {
            rpc_add_ons,
            da_config,
            gas_limit_config,
            operator_sdm_opt_in,
            sequencer_url,
            sequencer_headers,
            historical_rpc,
            ..
        } = add_ons;
        Self {
            rpc_add_ons,
            da_config,
            gas_limit_config,
            operator_sdm_opt_in,
            sequencer_url,
            sequencer_headers,
            historical_rpc,
            enable_tx_conditional,
            historical_rpc_block,
        }
    }
}

impl<N, EB> ConduitOpAddOns<N, EB>
where
    N: FullNodeComponents,
    OpEthApiBuilder: EthApiBuilder<N>,
{
    /// Replaces the Engine API builder.
    pub fn with_engine_api<T>(self, engine_api_builder: T) -> ConduitOpAddOns<N, T> {
        let Self {
            rpc_add_ons,
            da_config,
            gas_limit_config,
            operator_sdm_opt_in,
            sequencer_url,
            sequencer_headers,
            historical_rpc,
            enable_tx_conditional,
            historical_rpc_block,
        } = self;
        ConduitOpAddOns {
            rpc_add_ons: rpc_add_ons.with_engine_api(engine_api_builder),
            da_config,
            gas_limit_config,
            operator_sdm_opt_in,
            sequencer_url,
            sequencer_headers,
            historical_rpc,
            enable_tx_conditional,
            historical_rpc_block,
        }
    }
}

/// UPSTREAM-MIRROR(copy): op-reth/v2.11.0 `reth_optimism_node::node::UNSERVED_RPC_METHODS`
const UNSERVED_RPC_METHODS: &[&str] = &[
    "eth_getMultiProof",
    "eth_getBlockAccessListByBlockHash",
    "eth_getBlockAccessListByBlockNumber",
    "eth_getBlockAccessList",
    "eth_getBlockAccessListRaw",
    "debug_getRawBlockAccessList",
];

/// UPSTREAM-MIRROR(copy): op-reth/v2.11.0 `reth_optimism_node::node::ensure_no_computed_bals`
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

/// UPSTREAM-MIRROR(copy): op-reth/v2.11.0 `reth_optimism_node::node::remove_unserved_rpc_methods`
fn remove_unserved_rpc_methods(modules: &mut TransportRpcModules, auth_module: &mut AuthRpcModule) {
    for &method in UNSERVED_RPC_METHODS {
        modules.remove_method_from_configured(method);
        auth_module.remove_auth_method(method);
    }
}

/// UPSTREAM-MIRROR(copy): op-reth/v2.11.0 `<OpAddOns as NodeAddOns>::launch_add_ons`
///
/// Differs only in the historical RPC cutoff (see [`historical_rpc_cutoff`]) and
/// in launching the `EB` Engine API. Re-check this copy on every op-reth upgrade.
impl<N, EB> NodeAddOns<N> for ConduitOpAddOns<N, EB>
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
    EB: EngineApiBuilder<N>,
{
    type Handle = RpcHandle<N, <OpEthApiBuilder as EthApiBuilder<N>>::EthApi>;

    async fn launch_add_ons(self, ctx: AddOnsContext<'_, N>) -> eyre::Result<Self::Handle> {
        ensure_no_computed_bals(&ctx.config.rpc.rpc_state_cache)?;

        let Self {
            rpc_add_ons,
            da_config,
            gas_limit_config,
            operator_sdm_opt_in,
            sequencer_url,
            sequencer_headers,
            historical_rpc,
            enable_tx_conditional,
            historical_rpc_block,
        } = self;

        // Publish gas and fee metrics for the canonical head.
        ctx.node.task_executor().spawn_critical_task(
            "op chain head metrics",
            maintain_chain_head_metrics(ctx.node.provider().canonical_state_stream()),
        );

        let eth_config =
            EthConfigHandler::new(ctx.node.provider().clone(), ctx.node.evm_config().clone());

        let chain_spec = ctx.node.provider().chain_spec();
        let bedrock_block =
            chain_spec.op_fork_activation(OpHardfork::Bedrock).block_number().unwrap_or_default();

        // Conduit: forward below the CLI cutoff, else genesis `conduit.migrationBlock`, else
        // Bedrock as upstream does. A cutoff of 0 forwards nothing.
        let migration_block = ConduitOpChainSpec::from_op_chain_spec(&chain_spec)?.migration_block;
        let cutoff = historical_rpc_cutoff(historical_rpc_block, migration_block, bedrock_block);
        let maybe_historical_rpc = match (historical_rpc, cutoff) {
            (Some(historical_rpc), Some(cutoff)) => {
                info!(target: "reth::cli", cutoff, ?historical_rpc, "Using historical RPC endpoint below cutoff");
                let provider = ctx.node.provider().clone();
                let client = HistoricalRpcClient::new(&historical_rpc)?;
                Some(HistoricalRpc::new(provider, client, cutoff))
            }
            (None, _) if historical_rpc_block.is_some() => {
                return Err(eyre::eyre!(
                    "--rollup.historicalrpc.block requires --rollup.historicalrpc"
                ));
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

        let sdm_admin_ext = OpSdmAdminApi::new(operator_sdm_opt_in, chain_spec);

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
                let reth_node_builder::rpc::RpcModuleContainer { modules, auth_module, registry } =
                    container;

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
                // re-declares is put back and stays served.
                remove_unserved_rpc_methods(modules, auth_module);

                Ok(())
            })
            .await
    }
}

/// The block below which RPC requests go to the historical endpoint.
///
/// The CLI cutoff wins over genesis `conduit.migrationBlock`, which wins over a nonzero Bedrock
/// block (upstream's cutoff). `None` installs no historical layer.
fn historical_rpc_cutoff(
    cli_block: Option<u64>,
    migration_block: Option<u64>,
    bedrock_block: u64,
) -> Option<u64> {
    cli_block.or(migration_block).or((bedrock_block > 0).then_some(bedrock_block))
}

impl<N, EB> RethRpcAddOns<N> for ConduitOpAddOns<N, EB>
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
    EB: EngineApiBuilder<N>,
{
    type EthApi = <OpEthApiBuilder as EthApiBuilder<N>>::EthApi;

    fn hooks_mut(&mut self) -> &mut RpcHooks<N, Self::EthApi> {
        self.rpc_add_ons.hooks_mut()
    }
}

impl<N, EB> EngineValidatorAddOn<N> for ConduitOpAddOns<N, EB>
where
    N: FullNodeComponents<Types: OpNodeTypes>,
    OpEthApiBuilder: EthApiBuilder<N>,
    BasicEngineValidatorBuilder<OpEngineValidatorBuilder>: EngineValidatorBuilder<N>,
    EB: EngineApiBuilder<N>,
{
    type ValidatorBuilder = BasicEngineValidatorBuilder<OpEngineValidatorBuilder>;

    fn engine_validator_builder(&self) -> Self::ValidatorBuilder {
        EngineValidatorAddOn::engine_validator_builder(&self.rpc_add_ons)
    }
}
