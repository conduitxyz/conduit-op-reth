//! `eth_callBundle` that rejects oversized bundles before recovering any signer.

use alloy_rpc_types_mev::{EthCallBundle, EthCallBundleResponse};
use jsonrpsee::core::{RpcResult, async_trait};
use reth_rpc_eth_api::EthCallBundleApiServer;
use reth_rpc_eth_types::EthApiError;

/// The intrinsic gas of the cheapest transaction, a plain transfer.
const MIN_TRANSACTION_GAS: u64 = 21_000;

/// Upstream's `eth_callBundle` behind a transaction-count bound. Upstream recovers every signer
/// before it admits transactions against the block gas, so a bundle of many transactions costs a
/// recovery each even when most can never fit. Every transaction costs at least 21,000 gas, so a
/// bundle that can't pay that for all of them is rejected up front.
#[derive(Debug)]
pub struct BoundedCallBundle<B> {
    inner: B,
    call_gas_limit: u64,
}

impl<B> BoundedCallBundle<B> {
    /// Wraps `inner`, which simulates with `call_gas_limit` when a bundle sets no gas limit.
    pub const fn new(inner: B, call_gas_limit: u64) -> Self {
        Self { inner, call_gas_limit }
    }
}

#[async_trait]
impl<B: EthCallBundleApiServer> EthCallBundleApiServer for BoundedCallBundle<B> {
    async fn call_bundle(&self, request: EthCallBundle) -> RpcResult<EthCallBundleResponse> {
        // The limit upstream simulates against. Upstream itself rejects a requested limit above
        // the call gas limit before recovery.
        let block_gas_limit = request.gas_limit.unwrap_or(self.call_gas_limit);
        let tx_count = request.txs.len();
        if (tx_count as u64).saturating_mul(MIN_TRANSACTION_GAS) > block_gas_limit {
            return Err(EthApiError::InvalidParams(format!(
                "bundle of {tx_count} transactions exceeds the block gas limit of {block_gas_limit}"
            ))
            .into());
        }
        self.inner.call_bundle(request).await
    }
}
