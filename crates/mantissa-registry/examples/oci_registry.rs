//! Runs a disposable loopback registry for local OCI client checks.

use std::net::Ipv4Addr;

use mantissa_registry::{ContentStore, Limits, serve_loopback};
use tokio::net::TcpListener;

/// Gives Docker, ORAS, and the conformance suite a registry with isolated storage.
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let port = std::env::args()
        .nth(1)
        .map(|port| port.parse::<u16>())
        .transpose()?
        .unwrap_or(0);
    let directory = tempfile::tempdir()?;
    let store = ContentStore::open(directory.path().join("registry"), Limits::default())?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await?;
    let address = listener.local_addr()?;

    println!("http://{address}");
    serve_loopback(listener, store, |_, _, _| true, async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await?;

    Ok(())
}
