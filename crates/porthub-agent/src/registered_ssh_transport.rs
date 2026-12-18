//! An authenticated machine may connect its own sshd to a pending gateway
//! session. Neither a hostname nor shell instructions cross this protocol.
use crate::{
    control::Control,
    features::{Feature, Policy},
};
use anyhow::{Context, Result};
use futures_util::{SinkExt, StreamExt};
use std::{
    net::{Ipv4Addr, Ipv6Addr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::watch,
    task::JoinSet,
};
use tokio_tungstenite::tungstenite::{
    client::IntoClientRequest, protocol::WebSocketConfig, Message,
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

type RouteGuard = porthub_mesh::udp::SendPermit;
struct Offer {
    ticket: Uuid,
    port: u16,
    child: Option<(String, String)>,
}
fn parse_offer(value: &str) -> Option<Offer> {
    let mut fields = value.split('/');
    let ticket = fields.next()?.parse().ok()?;
    let port = fields.next()?.parse::<u16>().ok().filter(|p| *p != 0)?;
    let child = match fields.next() {
        None => None,
        Some(revision) => {
            let peer = fields.next()?;
            let (owner, id) = peer.split_once(':')?;
            if fields.next().is_some()
                || [owner, id]
                    .iter()
                    .any(|s| s.len() != 24 || !s.bytes().all(|b| b.is_ascii_hexdigit()))
                || revision.len() != 64
                || !revision.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return None;
            }
            Some((peer.to_owned(), revision.to_owned()))
        }
    };
    Some(Offer {
        ticket,
        port,
        child,
    })
}
pub(crate) struct Workers {
    jobs: JoinSet<()>,
    limit: usize,
}
impl Workers {
    pub(crate) fn new() -> Self {
        let limit = std::env::var("PORTHUB_SSH_TERMINAL_MAX_CONNECTIONS")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(64)
            .clamp(1, 1024);
        Self {
            jobs: JoinSet::new(),
            limit,
        }
    }
    pub(crate) fn offer(
        &mut self,
        reply: &crate::control::Reply,
        control: &Arc<Control>,
        policy: &watch::Receiver<Policy>,
        stop: &CancellationToken,
    ) {
        if !(reply.authenticated_tls || control.profile().allow_insecure_http_for_tests) {
            return;
        }
        while self.jobs.try_join_next().is_some() {}
        let Some(Offer {
            ticket,
            port,
            child,
        }) = reply
            .headers
            .get("x-porthub-ssh-dial")
            .and_then(|v| v.to_str().ok())
            .and_then(parse_offer)
        else {
            return;
        };
        if self.jobs.len() >= self.limit {
            return;
        }
        let control = control.clone();
        let mut policy = policy.clone();
        let stop = stop.clone();
        self.jobs.spawn(async move {
            let allowed = |p: &Policy| {
                p.enabled(Feature::SshTerminal)
                    && (child.is_none() || p.enabled(Feature::PrivateNetwork))
            };
            let enabled = allowed(&policy.borrow_and_update());
            let disabled = async {
                loop {
                    if policy.changed().await.is_err() || !allowed(&policy.borrow_and_update()) {
                        break;
                    }
                }
            };
            let run = async {
                let local = match (&child, enabled) {
                    (_, false) => None,
                    (None, true) => {
                        tokio::time::timeout(Duration::from_secs(3), connect_loopback(port))
                            .await
                            .ok()
                            .and_then(Result::ok)
                            .map(|s| (s, None))
                    }
                    #[cfg(all(feature = "private-stream", feature = "private-sparse"))]
                    (Some((peer, revision)), true) => {
                        crate::private_network::virtual_hosts::ssh_target(
                            control.profile(),
                            peer,
                            revision,
                            port,
                        )
                        .await
                        .inspect_err(|error| tracing::debug!(%peer, %error, "Could not reach assigned virtual SSH host"))
                        .ok()
                        .map(|(s, g)| (s, Some(g)))
                    }
                    #[cfg(not(all(feature = "private-stream", feature = "private-sparse")))]
                    (Some(_), true) => None,
                };
                let error = if !enabled {
                    Some("disabled")
                } else if local.is_none() {
                    Some("unreachable")
                } else {
                    None
                };
                let socket = open(&control, ticket, error).await?;
                if let Some((local, guard)) = local {
                    bridge(socket, local, guard).await?;
                }
                anyhow::Ok(())
            };
            tokio::select! {biased;_=stop.cancelled()=>{},_=disabled,if enabled=>{},_=run=>{}}
        });
    }
}
async fn connect_loopback(port: u16) -> Result<TcpStream> {
    if let Ok(stream) = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await {
        return Ok(stream);
    }
    Ok(TcpStream::connect((Ipv6Addr::LOCALHOST, port)).await?)
}
pub(crate) type Socket = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>;
async fn open(control: &Control, ticket: Uuid, error: Option<&str>) -> Result<Socket> {
    open_gateway(control, &format!("/api/machines/client/ssh/{ticket}"), &[], error.map(|e|("x-porthub-ssh-error",e))).await
}
pub(crate) async fn open_gateway(control: &Control, path: &str, query: &[(&str, String)], error: Option<(&str, &str)>) -> Result<Socket> {
    let mut last_error = String::from("Gateway unavailable");
    for base in control.authorities() {
        let attempt = async {
            let mut url = url::Url::parse(&base)?;
            let scheme = match url.scheme() {
                "https" => "wss",
                "http" if control.profile().allow_insecure_http_for_tests => "ws",
                _ => anyhow::bail!("Unauthenticated SSH gateway"),
            };
            url.set_scheme(scheme).ok().context("Invalid gateway URL")?;
            url.set_path(path);
            url.set_query(None);
            url.query_pairs_mut().extend_pairs(query.iter().map(|(k,v)|(*k,v.as_str())));
            let sources = control.stream_sources(&base).await?;
            let stream = porthub_mesh::underlay::connect(&url, &sources).await?;
            stream.set_nodelay(true)?;
            let mut request = url.as_str().into_client_request()?;
            request.headers_mut().insert(
                "authorization",
                format!("Bearer {}", control.profile().token).parse()?,
            );
            request.headers_mut().insert(
                "x-porthub-machine-id",
                control.profile().machine_id.parse()?,
            );
            if let Some((key, error)) = error {
                request.headers_mut().insert(tokio_tungstenite::tungstenite::http::HeaderName::from_bytes(key.as_bytes())?, error.parse()?);
            }
            control.sign_upgrade(&mut request)?;
            let limits = WebSocketConfig::default()
                .max_frame_size(Some(65536))
                .max_message_size(Some(65536));
            #[cfg(feature = "private-sparse")]
            let tls = control.forward_tls()?;
            #[cfg(not(feature = "private-sparse"))]
            let tls = None;
            let (socket, _) =
                tokio_tungstenite::client_async_tls_with_config(request, stream, Some(limits), tls)
                    .await?;
            Ok::<_, anyhow::Error>(socket)
        };
        match tokio::time::timeout(Duration::from_secs(4), attempt).await {
            Ok(Ok(socket)) => return Ok(socket),
            Ok(Err(error)) => last_error = error.to_string(),
            Err(_) => last_error = "Gateway connection timed out".into(),
        }
    }
    anyhow::bail!("{last_error}")
}
async fn bridge(socket: Socket, stream: TcpStream, guard: Option<RouteGuard>) -> Result<()> {
    let allowed = || -> Result<()> {
        anyhow::ensure!(
            guard.as_ref().is_none_or(RouteGuard::valid),
            "Virtual SSH assignment expired"
        );
        Ok(())
    };
    stream.set_nodelay(true)?;
    let (mut tx, mut rx) = socket.split();
    let (mut reader, mut writer) = stream.into_split();
    let up = async {
        let mut bytes = [0; 16384];
        loop {
            let n = reader.read(&mut bytes).await?;
            if n == 0 {
                tx.send(Message::Text("eof".into())).await?;
                return anyhow::Ok(());
            }
            allowed()?;
            tx.send(Message::Binary(bytes[..n].to_vec().into())).await?;
        }
    };
    let down = async {
        while let Some(frame) = rx.next().await {
            match frame? {
                Message::Binary(bytes) => {
                    allowed()?;
                    writer.write_all(&bytes).await?;
                }
                Message::Text(text) if text == "eof" => {
                    writer.shutdown().await?;
                    return Ok(());
                }
                Message::Ping(_) | Message::Pong(_) => {}
                _ => break,
            }
        }
        anyhow::bail!("SSH gateway closed")
    };
    let expired = async {
        loop {
            if let Err(err) = allowed() {
                return Err(err);
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    };
    tokio::select! { r=up=>r, r=down=>r, r=expired, if guard.is_some()=>r }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn virtual_offer_accepts_only_peer_ids_and_exact_assignment_revisions() {
        let ticket = Uuid::new_v4();
        let peer = "ab".repeat(12);
        let revision = "76".repeat(32);
        let offer = format!("{ticket}/22/{revision}/{peer}:{peer}");
        let child = parse_offer(&offer).unwrap().child.unwrap();
        assert_eq!(child, (format!("{peer}:{peer}"), revision.clone()));
        for bad in [
            format!("{ticket}/22/192.168.0.5"),
            format!("{ticket}/22/{revision}/192.168.0.5"),
            format!("{offer}/extra"),
            format!("{ticket}/0"),
            format!("{ticket}/22/secret/{peer}:{peer}"),
        ] {
            assert!(parse_offer(&bad).is_none());
        }
        assert!(parse_offer(&format!("{ticket}/22"))
            .unwrap()
            .child
            .is_none());
    }
    #[tokio::test]
    async fn carries_raw_loopback_ssh_bytes_and_releases_socket_at_disconnect() -> Result<()> {
        let sshd = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let local = connect_loopback(sshd.local_addr()?.port()).await?;
        let (mut sshd, _) = sshd.accept().await?;
        let gw = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = gw.local_addr()?;
        let remote = tokio::spawn(async move {
            let (s, _) = gw.accept().await?;
            anyhow::Ok(tokio_tungstenite::accept_async(s).await?)
        });
        let (client, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/")).await?;
        let mut server = remote.await??;
        let bridge = tokio::spawn(bridge(client, local, None));
        sshd.write_all(b"SSH-2.0-test\r\n").await?;
        assert_eq!(
            server.next().await.unwrap()?.into_data().as_ref(),
            b"SSH-2.0-test\r\n"
        );
        let packet = [0u8, 255, 128, 13, 10, 0, 3];
        server.send(Message::Binary(packet.to_vec().into())).await?;
        let mut received = [0; 7];
        sshd.read_exact(&mut received).await?;
        assert_eq!(received, packet);
        server.send(Message::Text("eof".into())).await?;
        tokio::time::timeout(Duration::from_secs(2), bridge).await???;
        assert_eq!(sshd.read(&mut received).await?, 0);
        Ok(())
    }
    #[tokio::test]
    async fn authenticated_offer_binds_machine_and_live_opt_out_closes_tunnel() -> Result<()> {
        let gateway = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let sshd = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let id = "0123456789abcdef01234567";
        let token = "ssh-transport-fixture-token";
        let ticket = Uuid::new_v4();
        let profile = serde_json::from_value(
            serde_json::json!({"server":format!("http://{}",gateway.local_addr()?),"machine_id":id,"token":token,"allow_insecure_http_for_tests":true}),
        )?;
        let control = Arc::new(Control::new(profile)?);
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(
            "x-porthub-ssh-dial",
            format!("{ticket}/{}", sshd.local_addr()?.port()).parse()?,
        );
        let reply = crate::control::Reply {
            authenticated_tls: false,
            status: reqwest::StatusCode::OK,
            headers,
            bytes: vec![],
        };
        let mut workers = Workers::new();
        let (policy, rx) = watch::channel(Policy::default());
        let stop = CancellationToken::new();
        workers.offer(&reply, &control, &rx, &stop);
        let (mut origin, _) = tokio::time::timeout(Duration::from_secs(4), sshd.accept()).await??;
        let (s, _) = tokio::time::timeout(Duration::from_secs(4), gateway.accept()).await??;
        let mut ws = tokio_tungstenite::accept_hdr_async(
            s,
            |req: &tokio_tungstenite::tungstenite::handshake::server::Request, resp| {
                assert_eq!(
                    req.uri().path(),
                    format!("/api/machines/client/ssh/{ticket}")
                );
                assert_eq!(req.headers()["authorization"], format!("Bearer {token}"));
                assert_eq!(req.headers()["x-porthub-machine-id"], id);
                Ok(resp)
            },
        )
        .await?;
        origin.write_all(b"SSH-2.0-fixture\r\n").await?;
        assert_eq!(
            ws.next().await.unwrap()?.into_data().as_ref(),
            b"SSH-2.0-fixture\r\n"
        );
        policy.send_replace(serde_json::from_value(
            serde_json::json!({"disabled":{"ssh-terminal":true}}),
        )?);
        let mut buf = [0; 1];
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), origin.read(&mut buf)).await??,
            0
        );
        Ok(())
    }
}
