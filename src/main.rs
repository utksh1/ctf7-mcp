mod adapter;
mod config;
mod console;
mod ctfd;
mod http;
mod server;

use std::sync::Arc;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // MCP stdio servers must not print anything else to stdout.
    let cfg_path = config::config_path();
    let cfg = config::load(&cfg_path);
    let state = Arc::new(server::State::new(cfg_path, cfg));
    server::run(state).await
}
