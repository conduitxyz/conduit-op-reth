//! Conduit extension subcommands plugged into the reth CLI.
//!
//! Reuses the upstream `reth_optimism_cli` command implementations directly. Since op-reth
//! v2.10.0 they parse `--chain` with upstream's `OpChainSpecParser` rather than a parser we
//! choose. That yields the same genesis as the node for every Conduit genesis except the legacy
//! Canyon chains, whose genesis header Conduit reseals; the commands refuse those chains.

use clap::Subcommand;
use conduit_op_reth_node::chainspec::uses_legacy_genesis_header;
use reth_chainspec::EthChainSpec;
use reth_cli_runner::CliRunner;
use reth_ethereum_cli::ExtendedCommand;
use reth_optimism_cli::commands::op_proofs;
use reth_optimism_node::OpNode;

/// Conduit extension subcommands provided on top of the standard reth CLI.
#[derive(Debug, Subcommand)]
pub enum ConduitSubCommand {
    /// Manage storage of historical proofs in expanded trie db in fault proof window.
    #[command(name = "proofs")]
    Proofs(op_proofs::Command),
}

impl ExtendedCommand for ConduitSubCommand {
    fn execute(self, runner: CliRunner) -> eyre::Result<()> {
        match self {
            Self::Proofs(command) => {
                if let Some(spec) = command.chain_spec() {
                    ensure_upstream_genesis(spec.chain_id())?;
                }
                let runtime = runner.runtime();
                runner.run_blocking_until_ctrl_c(command.execute::<OpNode>(runtime))
            }
        }
    }
}

/// Rejects chains whose genesis upstream's parser cannot reproduce, before the command opens the
/// datadir and fails on a genesis hash mismatch.
fn ensure_upstream_genesis(chain_id: u64) -> eyre::Result<()> {
    eyre::ensure!(
        !uses_legacy_genesis_header(chain_id),
        "`proofs` commands do not support chain {chain_id}: its legacy Canyon genesis header \
         differs from the one upstream's chain spec parser builds"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use conduit_op_reth_node::chainspec::ConduitOpChainSpecParser;
    use reth_cli::chainspec::ChainSpecParser;
    use reth_optimism_cli::chainspec::OpChainSpecParser;

    const SAIGON_GENESIS: &str =
        include_str!(concat!(env!("CARGO_WORKSPACE_DIR"), "/tests/fixtures/saigon-genesis.json"));

    fn write_genesis(name: &str, json: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("conduit-op-reth-cmd-test-{name}"));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("genesis.json");
        std::fs::write(&path, json).unwrap();
        path
    }

    /// Upstream `proofs` commands parse `--chain` themselves, so they must see the node's genesis
    /// identity, including when the genesis carries a `conduit` section.
    #[test]
    fn upstream_parser_matches_conduit_parser_genesis_identity() {
        let mut genesis: serde_json::Value = serde_json::from_str(SAIGON_GENESIS).unwrap();
        genesis["config"]["conduit"] = serde_json::json!({
            "stateOverrideFork0": { "time": 1234567890, "updates": {} }
        });
        let path = write_genesis("conduit-section", &serde_json::to_string(&genesis).unwrap());

        let conduit_spec = ConduitOpChainSpecParser::parse(path.to_str().unwrap()).unwrap();
        let upstream_spec = OpChainSpecParser::parse(path.to_str().unwrap()).unwrap();
        std::fs::remove_dir_all(path.parent().unwrap()).ok();

        assert_eq!(upstream_spec.genesis_hash(), conduit_spec.genesis_hash());
        assert_eq!(upstream_spec.chain(), conduit_spec.chain());
        assert_eq!(upstream_spec.genesis_header(), conduit_spec.genesis_header());
        ensure_upstream_genesis(conduit_spec.chain_id()).unwrap();
    }

    /// For legacy Canyon chains Conduit reseals the genesis header without Shanghai fields, so
    /// upstream's parse differs and the `proofs` commands must refuse the chain.
    #[test]
    fn legacy_canyon_chains_are_refused() {
        // Chain 1740 is in Conduit's LEGACY_CANYON_GENESIS_CHAIN_IDS.
        let mut genesis: serde_json::Value = serde_json::from_str(SAIGON_GENESIS).unwrap();
        let config = genesis["config"].as_object_mut().unwrap();
        config.insert("chainId".to_string(), serde_json::json!(1740));
        for key in [
            "shanghaiTime",
            "cancunTime",
            "pragueTime",
            "ecotoneTime",
            "fjordTime",
            "graniteTime",
            "holoceneTime",
            "isthmusTime",
            "jovianTime",
        ] {
            config.remove(key);
        }
        let path = write_genesis("legacy-canyon", &serde_json::to_string(&genesis).unwrap());

        let conduit_spec = ConduitOpChainSpecParser::parse(path.to_str().unwrap()).unwrap();
        let upstream_spec = OpChainSpecParser::parse(path.to_str().unwrap()).unwrap();
        std::fs::remove_dir_all(path.parent().unwrap()).ok();

        assert_ne!(
            conduit_spec.genesis_hash(),
            upstream_spec.genesis_hash(),
            "legacy Canyon reseal no longer differs from upstream parse; \
             if upstream adopted it, the `proofs` refusal may be removable — re-verify",
        );
        assert!(ensure_upstream_genesis(upstream_spec.chain_id()).is_err());
    }
}
