//! Conduit extension subcommands plugged into the reth CLI.
//!
//! Reuses the upstream `reth_optimism_cli` command implementations directly. They parse
//! `--chain` with upstream's parser, which ignores the genesis `conduit` section and skips the
//! legacy Canyon genesis header reseal. Both only matter for the genesis hash and fork IDs, which
//! these commands never check: they open storage read-only, so genesis is not initialized or
//! compared.

use clap::Subcommand;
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
                let runtime = runner.runtime();
                runner.run_blocking_until_ctrl_c(command.execute::<OpNode>(runtime))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use conduit_op_reth_node::chainspec::ConduitOpChainSpecParser;
    use reth_chainspec::EthChainSpec;
    use reth_cli::chainspec::ChainSpecParser;
    use reth_optimism_cli::chainspec::OpChainSpecParser;

    const SAIGON_GENESIS: &str =
        include_str!(concat!(env!("CARGO_WORKSPACE_DIR"), "/tests/fixtures/saigon-genesis.json"));

    /// Upstream's parser, which the `proofs` commands use, must accept a genesis carrying a
    /// `conduit` section and resolve the same chain and datadir as the node.
    #[test]
    fn proofs_parser_accepts_conduit_genesis() {
        let mut genesis: serde_json::Value = serde_json::from_str(SAIGON_GENESIS).unwrap();
        genesis["config"]["conduit"] = serde_json::json!({
            "stateOverrideFork0": { "time": 1234567890, "updates": {} }
        });
        let dir = std::env::temp_dir().join("conduit-op-reth-cmd-test-conduit-section");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("genesis.json");
        std::fs::write(&path, serde_json::to_string(&genesis).unwrap()).unwrap();

        let node_spec = ConduitOpChainSpecParser::parse(path.to_str().unwrap()).unwrap();
        let proofs_spec = OpChainSpecParser::parse(path.to_str().unwrap()).unwrap();
        std::fs::remove_dir_all(&dir).ok();

        assert_eq!(proofs_spec.chain(), node_spec.chain());
        assert_eq!(proofs_spec.genesis().number, node_spec.genesis().number);
    }
}
