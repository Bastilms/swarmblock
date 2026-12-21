//! swarmblockctl: Kommandozeile fuer die REST-Admin-API des Masters.

use clap::Parser;

#[tokio::main(flavor = "current_thread")]
async fn main() -> std::process::ExitCode {
    let cli = swarmblock_cli::cli::Cli::parse();
    match swarmblock_cli::run(cli).await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            std::process::ExitCode::FAILURE
        }
    }
}
