//! The full node.
#[tokio::main]
async fn main() -> std::process::ExitCode {
    frith_node::cli::main(None).await
}
