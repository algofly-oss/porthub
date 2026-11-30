use super::{endpoint, transport};
use anyhow::{ensure, Context, Result};
use std::time::Duration;
use tokio::{
    io::{AsyncWriteExt, BufReader},
    net::TcpListener,
};
use tokio_util::sync::CancellationToken;

use porthub_mesh::peer_forward::{Ready, Request};

pub(super) async fn run(
    listen: &str,
    connect: &str,
    registration: Option<&str>,
    user: bool,
    cancel: CancellationToken,
) -> Result<()> {
    let endpoints = format!("{listen} -> {connect}");
    let (listen, connect) = endpoint::pair(listen, connect)?;
    let listen_on_peer = listen.peer.is_some();
    let (remote, local) = if listen_on_peer {
        (&listen, &connect)
    } else {
        (&connect, &listen)
    };
    let layout = if user {
        crate::service::Layout::user()?
    } else {
        crate::service::Layout::system()?
    };
    let registration = crate::expose::select_registration(&layout, registration)?;
    let listener = if listen_on_peer {
        None
    } else {
        Some(
            TcpListener::bind(local.address)
                .await
                .context("Could not bind local forwarding port")?,
        )
    };
    let request = Request {
        peer: remote.peer.clone().context("Missing peer")?,
        listen_on_peer,
        address: remote.address,
        local_port: local.address.port(),
    };
    let mut stream = crate::exposure_broker::connect_stream(&layout, &registration.id).await?;
    let mut request = serde_json::to_value(&request)?;
    request["operation"] = "peer_forward".into();
    let mut bytes = serde_json::to_vec(&request)?;
    bytes.push(b'\n');
    stream.write_all(&bytes).await?;
    let mut stream = BufReader::new(stream);
    let ready: Ready = tokio::select! {
        _ = cancel.cancelled() => return Ok(()),
        reply = tokio::time::timeout(Duration::from_secs(45), crate::exposure_protocol::line(&mut stream)) =>
            serde_json::from_slice(&reply.context("Peer forwarding setup timed out")??)?,
    };
    ensure!(
        ready.ready && ready.error.is_none(),
        "{}",
        ready
            .error
            .as_deref()
            .unwrap_or("Peer forwarding unavailable")
    );
    let direction = if listen_on_peer { "remote" } else { "local" };
    println!("Forward ready ({direction} listener): {endpoints}. Press Ctrl+C to stop.");
    transport::run(
        stream,
        listener,
        listen_on_peer.then_some(local.address),
        cancel,
    )
    .await
}
