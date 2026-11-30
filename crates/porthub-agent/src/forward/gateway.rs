use crate::{
    control::Control,
    features::{Feature, Policy},
    registered_ssh_transport::{open_gateway, Socket},
};
use anyhow::{ensure, Context, Result};
use futures_util::{SinkExt, StreamExt};
use porthub_mesh::peer_forward::{Assignment, Ready, Request, HEADER, PATH};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpListener,
    sync::watch,
    task::JoinSet,
};
use tokio_tungstenite::tungstenite::Message;
use tokio_util::sync::CancellationToken;

async fn json<T: serde::de::DeserializeOwned>(socket: &mut Socket) -> Result<T> {
    loop {
        match socket
            .next()
            .await
            .context("Forward gateway disconnected")??
        {
            Message::Text(text) => return Ok(serde_json::from_str(&text)?),
            Message::Ping(_) | Message::Pong(_) => {}
            _ => anyhow::bail!("Invalid forwarding setup response"),
        }
    }
}
pub(crate) async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    mut local: BufReader<S>,
    control: Arc<Control>,
    mut message: serde_json::Value,
    cancel: CancellationToken,
) -> Result<()> {
    message
        .as_object_mut()
        .context("Invalid forward request")?
        .remove("operation");
    let request: Request = serde_json::from_value(message)?;
    ensure!(request.valid(), "Invalid forward endpoint");
    let connect = async {
        let query = [
            ("peer", request.peer),
            ("listen_on_peer", request.listen_on_peer.to_string()),
            ("address", request.address.to_string()),
            ("local_port", request.local_port.to_string()),
        ];
        let mut socket = open_gateway(&control, PATH, &query, None).await?;
        let ready: Ready = json(&mut socket).await?;
        ensure!(
            ready.ready && ready.error.is_none(),
            "{}",
            ready.error.as_deref().unwrap_or("Peer rejected forward")
        );
        Ok::<_, anyhow::Error>(socket)
    };
    let result = tokio::select! {
        _ = cancel.cancelled() => return Ok(()),
        // No multiplexed data is permitted until setup succeeds. EOF here
        // means the CLI cancelled while its peer was still being contacted.
        _ = local.fill_buf() => return Ok(()),
        result = tokio::time::timeout(Duration::from_secs(40),connect) => result.context("Forward setup timed out").and_then(|value|value),
    };
    match result {
        Ok(socket) => {
            local.write_all(b"{\"ready\":true}\n").await?;
            tokio::select! {_ = cancel.cancelled() => Ok(()), result = bridge(socket,local) => result}
        }
        Err(error) => {
            let reply = serde_json::json!({"ready":false,"error":error.to_string()});
            local.write_all(format!("{reply}\n").as_bytes()).await?;
            Ok(())
        }
    }
}

pub struct Workers {
    jobs: JoinSet<()>,
}
impl Workers {
    pub fn new() -> Self {
        Self {
            jobs: JoinSet::new(),
        }
    }
    pub fn offer(
        &mut self,
        reply: &crate::control::Reply,
        control: &Arc<Control>,
        policy: &watch::Receiver<Policy>,
        stop: &CancellationToken,
    ) {
        while self.jobs.try_join_next().is_some() {}
        if !(reply.authenticated_tls || control.profile().allow_insecure_http_for_tests)
            || self.jobs.len() >= 32
        {
            return;
        }
        let Some(ticket) = reply
            .headers
            .get(HEADER)
            .and_then(|h| h.to_str().ok())
            .and_then(|s| s.parse::<uuid::Uuid>().ok())
        else {
            return;
        };
        let control = control.clone();
        let mut policy = policy.clone();
        let stop = stop.clone();
        self.jobs.spawn(async move {
            let enabled = policy.borrow_and_update().enabled(Feature::PrivateNetwork);
            let disabled = async {
                loop {if policy.changed().await.is_err() || !policy.borrow_and_update().enabled(Feature::PrivateNetwork) {break;}}
            };
            let work = async {
                let mut socket = open_gateway(&control,&format!("{PATH}/{ticket}"),&[],None).await?;
                let assignment:Assignment = tokio::time::timeout(Duration::from_secs(10),json(&mut socket)).await??;
                ensure!(assignment.address.port()!=0 && (assignment.listen || !assignment.address.ip().is_unspecified()) && !assignment.address.ip().is_multicast(),"Invalid forward assignment");
                let listener = if !enabled {
                    Err(anyhow::anyhow!("Private-network access is disabled locally"))
                } else if assignment.listen {
                    TcpListener::bind(assignment.address).await.map(Some).context("Could not bind peer listening port")
                } else {Ok(None)};
                let listener = match listener {
                    Ok(listener) => listener,
                    Err(error) => {
                        socket.send(Message::Text(serde_json::json!({"ready":false,"error":error.to_string()}).to_string().into())).await?;
                        return Ok(());
                    }
                };
                socket.send(Message::Text("{\"ready\":true}".into())).await?;
                let (wire,transport) = tokio::io::duplex(65536);
                tokio::select! {
                    result = bridge(socket,wire) => result,
                    result = super::transport::run(transport,listener,(!assignment.listen).then_some(assignment.address),stop.child_token()) => result,
                }
            };
            tokio::select! {
                _=stop.cancelled()=>{},
                _=disabled,if enabled=>{},
                result=work=>if let Err(error)=result {tracing::debug!(%error,"Peer forward ended");},
            }
        });
    }
}

async fn bridge<S: AsyncRead + AsyncWrite + Unpin>(socket: Socket, stream: S) -> Result<()> {
    let (mut tx, mut rx) = socket.split();
    let (mut read, mut write) = tokio::io::split(stream);
    let up = async {
        let mut bytes = [0u8; 16384];
        let mut heartbeat = tokio::time::interval(Duration::from_secs(20));
        heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            let message = tokio::select! {
                result = read.read(&mut bytes) => {
                    let n = result?;
                    if n == 0 { return Ok(()); }
                    Message::Binary(bytes[..n].to_vec().into())
                }
                _ = heartbeat.tick() => Message::Ping(Vec::new().into()),
            };
            tokio::time::timeout(Duration::from_secs(30), tx.send(message))
                .await.context("Forward gateway write timed out")??;
        }
    };
    let down = async {
        while let Some(message) = tokio::time::timeout(Duration::from_secs(65), rx.next())
            .await.context("Forward gateway stopped responding")? {
            match message? {
                Message::Binary(bytes) => write.write_all(&bytes).await?,
                Message::Ping(_) | Message::Pong(_) => {}
                Message::Close(_) => return Ok(()),
                _ => anyhow::bail!("Unexpected forward data"),
            }
        }
        Ok(())
    };
    tokio::select! {result=up=>result,result=down=>result}
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn idle_forward_sends_keepalive_without_injecting_tcp_bytes() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await?;
            anyhow::Ok(tokio_tungstenite::accept_async(stream).await?)
        });
        let (socket, _) = tokio_tungstenite::connect_async(format!("ws://{address}")).await?;
        let mut server = server.await??;
        let (wire, mut client) = tokio::io::duplex(1024);
        let task = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(bridge(socket, wire)));
        assert!(matches!(tokio::time::timeout(Duration::from_secs(2), server.next()).await?.context("Missing ping")??, Message::Ping(_)));
        server.flush().await?;
        server.send(Message::Binary(b"callback".to_vec().into())).await?;
        let mut received = [0; 8];
        tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut received)).await??;
        assert_eq!(&received, b"callback");
        server.close(None).await?;
        tokio::time::timeout(Duration::from_secs(2), task).await???;
        assert_eq!(client.read(&mut received).await?, 0);
        Ok(())
    }
}
