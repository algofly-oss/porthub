//! Single-use reverse TCP rendezvous for registered hosts. Only the enrolled
//! machine may claim a ticket issued by its owner's SSH session manager.
use crate::{
    domain::machine_client,
    error::{ApiError, ApiResult},
    App,
};
use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Path, State,
    },
    http::{HeaderMap, HeaderValue, StatusCode},
    response::Response,
    routing::get,
    Router,
};
use futures_util::{SinkExt, StreamExt};
use mongodb::bson::{doc, oid::ObjectId};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    sync::{oneshot, watch},
    time::Instant,
};
use uuid::Uuid;

pub const HEADER: &str = "x-porthub-ssh-dial";
const WAIT: Duration = Duration::from_secs(20);
const OFFER_LEASE: Duration = Duration::from_secs(2);
pub(crate) fn assignment_revision(generation: &str, target: std::net::Ipv4Addr) -> String {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(b"porthub-virtual-ssh-v1\0");
    hash.update(generation.as_bytes());
    hash.update(target.octets());
    format!("{:x}", hash.finalize())
}
struct Child {
    id: ObjectId,
    revision: String,
}
struct Pending {
    child: Option<Child>,
    owner: ObjectId,
    machine: ObjectId,
    port: u16,
    expires: Instant,
    redeliver_at: watch::Sender<Option<Instant>>,
    ready: oneshot::Sender<ApiResult<DuplexStream>>,
}
impl Pending {
    fn eligible(&self, machine: ObjectId, now: Instant) -> bool {
        self.machine == machine
            && self.expires > now
            && self
                .redeliver_at
                .borrow()
                .is_none_or(|deadline| deadline <= now)
    }
}
#[derive(Default)]
pub struct Hub(Mutex<HashMap<Uuid, Pending>>);
impl Hub {
    pub(crate) fn wants_delivery(&self, id: &str) -> bool {
        let Ok(machine) = ObjectId::parse_str(id) else {
            return false;
        };
        self.0
            .lock()
            .unwrap()
            .values()
            .any(|p| p.eligible(machine, Instant::now()))
    }
    pub(crate) fn deliver(&self, id: &str, headers: &mut HeaderMap) {
        let Ok(machine) = ObjectId::parse_str(id) else {
            return;
        };
        let mut entries = self.0.lock().unwrap();
        if let Some((ticket, p)) = entries
            .iter_mut()
            .filter(|(_, p)| p.eligible(machine, Instant::now()))
            .min_by_key(|(_, p)| *p.redeliver_at.borrow())
        {
            let offer = match &p.child {
                Some(child) => format!(
                    "{ticket}/{}/{}/{}:{}",
                    p.port, child.revision, p.owner, child.id
                ),
                None => format!("{ticket}/{}", p.port),
            };
            headers.insert(
                HEADER,
                HeaderValue::from_str(&offer).expect("UUID and port are valid header text"),
            );
            p.redeliver_at
                .send_replace(Some(Instant::now() + OFFER_LEASE));
        }
    }
}
struct Ticket<'a>(&'a Hub, Uuid);
impl Drop for Ticket<'_> {
    fn drop(&mut self) {
        self.0 .0.lock().unwrap().remove(&self.1);
    }
}
pub async fn dial(
    app: &Arc<App>,
    owner: ObjectId,
    machine: ObjectId,
    port: u16,
) -> ApiResult<DuplexStream> {
    dial_target(app, owner, machine, port, None).await
}
pub(crate) async fn dial_virtual(
    app: &Arc<App>,
    owner: ObjectId,
    expected: &crate::registered_ssh::virtuals::Binding,
    port: u16,
) -> ApiResult<DuplexStream> {
    let child = Child {
        id: expected.child,
        revision: assignment_revision(&expected.generation, expected.target),
    };
    verify_child(app, owner, expected.provider, &child).await?;
    dial_target(app, owner, expected.provider, port, Some(child)).await
}
async fn verify_child(
    app: &App,
    owner: ObjectId,
    provider: ObjectId,
    child: &Child,
) -> ApiResult<()> {
    let b = crate::registered_ssh::virtuals::binding(app, owner, child.id).await?;
    if b.provider != provider || assignment_revision(&b.generation, b.target) != child.revision {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "Virtual host assignment changed.",
        ));
    }
    Ok(())
}
async fn dial_target(
    app: &Arc<App>,
    owner: ObjectId,
    machine: ObjectId,
    port: u16,
    child: Option<Child>,
) -> ApiResult<DuplexStream> {
    if port == 0 {
        return Err(ApiError::bad_request("Invalid SSH port"));
    }
    let record=app.collection("machines").find_one(doc!{"_id":machine,"user_id":owner,"enabled":{"$ne":false},"deletion_pending":{"$ne":true},"kind":{"$ne":"virtual_host"}}).await?.ok_or_else(||ApiError::new(StatusCode::NOT_FOUND,"Registered machine unavailable"))?;
    if crate::domain::inventory::status(app, &record) != "online" {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "Machine is offline",
        ));
    }
    match record.get_str("ssh_terminal_state").ok() {
        Some("ready") => {}
        Some("disabled") => {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "SSH terminal access is disabled on this machine",
            ))
        }
        _ => {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "Update the PortHub agent on this machine to use SSH terminals",
            ))
        }
    }
    if child.is_some() && record.get_bool("ssh_virtual_host_capable") != Ok(true) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "Update the provider's PortHub agent to connect to virtual hosts over SSH.",
        ));
    }
    let ticket = Uuid::new_v4();
    let (ready, rx) = oneshot::channel();
    let (redeliver_at, mut offers) = watch::channel(None);
    {
        let mut entries = app.ssh_transport.0.lock().unwrap();
        if entries.len() >= 256 || entries.values().filter(|p| p.machine == machine).count() >= 8 {
            return Err(ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "Too many SSH connections pending",
            ));
        }
        entries.insert(
            ticket,
            Pending {
                child,
                owner,
                machine,
                port,
                redeliver_at,
                expires: Instant::now() + WAIT,
                ready,
            },
        );
    }
    let _guard = Ticket(&app.ssh_transport, ticket);
    let id = machine.to_hex();
    app.config_signals.changed(&id);
    // A config HTTP response can be cancelled after its headers are prepared.
    // Wake the next long poll when its offer lease expires. This future exists
    // only while the original dial is pending and stops at claim or timeout.
    let wait_for_claim = async {
        tokio::pin!(rx);
        loop {
            tokio::select! {
                result = &mut rx => return result,
                changed = offers.changed() => {
                    if changed.is_err() { return rx.await; }
                    let deadline = *offers.borrow_and_update();
                    if let Some(deadline) = deadline {
                        tokio::select! {
                            result = &mut rx => return result,
                            _ = tokio::time::sleep_until(deadline) => app.config_signals.changed(&id),
                        }
                    }
                }
            }
        }
    };
    tokio::time::timeout(WAIT, wait_for_claim)
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::GATEWAY_TIMEOUT,
                "Machine did not answer the SSH connection request",
            )
        })?
        .map_err(|_| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                "Machine disconnected during SSH setup",
            )
        })?
}
pub fn router() -> Router<Arc<App>> {
    Router::new().route("/api/machines/client/ssh/{ticket}", get(claim))
}
async fn claim(
    State(app): State<Arc<App>>,
    Path(ticket): Path<Uuid>,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> ApiResult<Response> {
    let id = headers
        .get("x-porthub-machine-id")
        .and_then(|h| h.to_str().ok())
        .ok_or_else(ApiError::unauthenticated)?;
    let token = headers
        .get("authorization")
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .ok_or_else(ApiError::unauthenticated)?;
    let machine = machine_client::authenticate(&app, id, token).await?;
    crate::device::Proof::get(&uri, &headers)
        .check(&app, &machine)
        .await?;
    let missing = || ApiError::new(StatusCode::NOT_FOUND, "SSH connection request expired");
    let pending = {
        let mut entries = app.ssh_transport.0.lock().unwrap();
        let p = entries.get(&ticket).ok_or_else(missing)?;
        if p.redeliver_at.borrow().is_none()
            || p.expires <= Instant::now()
            || machine.get_object_id("_id").ok() != Some(p.machine)
            || machine.get_object_id("user_id").ok() != Some(p.owner)
        {
            return Err(missing());
        }
        entries.remove(&ticket).expect("locked entry")
    };
    if let Some(child) = &pending.child {
        let validation = if machine.get_str("ssh_terminal_state") != Ok("ready")
            || machine.get_bool("ssh_virtual_host_capable") != Ok(true)
        {
            Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "Virtual host SSH disabled on provider.",
            ))
        } else {
            verify_child(&app, pending.owner, pending.machine, child).await
        };
        if let Err(error) = validation {
            let status = error.status;
            let _ = pending.ready.send(Err(error));
            return Err(ApiError::new(
                status,
                "Virtual host SSH assignment unavailable.",
            ));
        }
    }
    if let Some(reason) = headers.get("x-porthub-ssh-error") {
        let error = if reason == "disabled" {
            "SSH terminal access is disabled on this machine"
        } else if pending.child.is_some() {
            "The provider could not connect to the assigned virtual host SSH service"
        } else {
            "Could not connect to the machine's local SSH service"
        };
        let _ = pending
            .ready
            .send(Err(ApiError::new(StatusCode::BAD_GATEWAY, error)));
        return Err(ApiError::new(StatusCode::CONFLICT, error));
    }
    Ok(ws
        .max_frame_size(65536)
        .max_message_size(65536)
        .on_upgrade(move |socket| async move {
            let (client, wire) = tokio::io::duplex(65536);
            if pending.ready.send(Ok(client)).is_ok() {
                bridge(socket, wire).await;
            }
        }))
}
async fn bridge(socket: WebSocket, wire: DuplexStream) {
    let (mut tx, mut rx) = socket.split();
    let (mut reader, mut writer) = tokio::io::split(wire);
    let up = async {
        while let Some(Ok(msg)) = rx.next().await {
            match msg {
                Message::Binary(data) => writer.write_all(&data).await.map_err(|_| ())?,
                Message::Text(text) if text == "eof" => {
                    writer.shutdown().await.map_err(|_| ())?;
                    return Ok(());
                }
                Message::Ping(_) | Message::Pong(_) => {}
                _ => break,
            }
        }
        Err::<(), ()>(())
    };
    let down = async {
        let mut buf = [0; 16384];
        loop {
            let n = reader.read(&mut buf).await.map_err(|_| ())?;
            if n == 0 {
                tx.send(Message::Text("eof".into())).await.map_err(|_| ())?;
                return Ok::<(), ()>(());
            }
            tx.send(Message::Binary(buf[..n].to_vec().into()))
                .await
                .map_err(|_| ())?;
        }
    };
    tokio::select! { _=up=>{}, _=down=>{} }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn unclaimed_ticket_is_redelivered_only_after_lease_to_intended_machine() {
        let hub = Hub::default();
        let machine = ObjectId::new();
        let foreign = ObjectId::new();
        let ticket = Uuid::new_v4();
        let (ready, _rx) = oneshot::channel();
        hub.0.lock().unwrap().insert(
            ticket,
            Pending {
                child: None,
                owner: ObjectId::new(),
                machine,
                port: 2202,
                expires: Instant::now() + WAIT,
                redeliver_at: watch::channel(None).0,
                ready,
            },
        );
        let mut h = HeaderMap::new();
        hub.deliver(&foreign.to_hex(), &mut h);
        assert!(h.is_empty());
        assert!(hub.wants_delivery(&machine.to_hex()));
        hub.deliver(&machine.to_hex(), &mut h);
        assert_eq!(h[HEADER].to_str().unwrap(), format!("{ticket}/2202"));
        h.clear();
        assert!(!hub.wants_delivery(&machine.to_hex()));
        hub.deliver(&machine.to_hex(), &mut h);
        assert!(h.is_empty());
        tokio::time::sleep(OFFER_LEASE).await;
        hub.deliver(&foreign.to_hex(), &mut h);
        assert!(h.is_empty());
        assert!(hub.wants_delivery(&machine.to_hex()));
        hub.deliver(&machine.to_hex(), &mut h);
        assert_eq!(h[HEADER].to_str().unwrap(), format!("{ticket}/2202"));
        drop(Ticket(&hub, ticket));
        assert!(hub.0.lock().unwrap().is_empty());
    }
    #[tokio::test]
    #[ignore = "requires an isolated Mongo fixture"]
    async fn enrolled_machine_can_claim_its_owners_dial_once() -> anyhow::Result<()> {
        use std::future::IntoFuture;
        use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Message as Frame};
        let db = mongodb::Client::with_uri_str(std::env::var("PORTHUB_TEST_MONGO_URI")?)
            .await?
            .database(&format!(
                "porthub_ssh_transport_{}",
                Uuid::new_v4().simple()
            ));
        let app = Arc::new(App::new(Default::default(), db.clone()));
        let exercise = async {
            let (owner, machine, other) = (ObjectId::new(), ObjectId::new(), ObjectId::new());
            for (id, token) in [(machine, "fixture-enrollment"), (other, "other-fixture")] {
                app.collection("machines").insert_one(doc!{"_id":id,"user_id":owner,"token":token,"enabled":true,"ssh_terminal_state":"ready","last_seen_at":mongodb::bson::DateTime::now()}).await?;
            }
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let addr = listener.local_addr()?;
            let _server = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(
                axum::serve(listener, router().with_state(app.clone())).into_future(),
            ));
            let req = {
                let app = app.clone();
                tokio::spawn(async move { dial(&app, owner, machine, 2202).await })
            };
            let id = machine.to_hex();
            while !app.ssh_transport.wants_delivery(&id) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let mut h = HeaderMap::new();
            app.ssh_transport.deliver(&id, &mut h);
            let first_offer = h.remove(HEADER).unwrap();
            let signal = app.config_signals.subscribe(&id);
            tokio::time::timeout(OFFER_LEASE + Duration::from_secs(1), signal.notified()).await?;
            app.ssh_transport.deliver(&id, &mut h);
            assert_eq!(h[HEADER], first_offer);
            let (ticket, port) = h[HEADER].to_str()?.split_once('/').unwrap();
            assert_eq!(port, "2202");
            let connect = |id: ObjectId, token: &str| -> anyhow::Result<_> {
                let mut r = format!("ws://{addr}/api/machines/client/ssh/{ticket}")
                    .into_client_request()?;
                r.headers_mut()
                    .insert("authorization", format!("Bearer {token}").parse()?);
                r.headers_mut()
                    .insert("x-porthub-machine-id", id.to_hex().parse()?);
                Ok(tokio_tungstenite::connect_async(r))
            };
            assert!(connect(other, "other-fixture")?.await.is_err());
            assert!(connect(machine, "incorrect")?.await.is_err());
            let (a, b) = tokio::join!(
                connect(machine, "fixture-enrollment")?,
                connect(machine, "fixture-enrollment")?
            );
            assert_ne!(
                a.is_ok(),
                b.is_ok(),
                "exactly one concurrent claim must win"
            );
            let (mut ws, _) = a.or(b)?;
            let mut stream = req.await?.map_err(|e| anyhow::anyhow!("{}", e.detail))?;
            stream.write_all(b"SSH-2.0-client\r\n").await?;
            assert_eq!(
                ws.next().await.unwrap()?.into_data().as_ref(),
                b"SSH-2.0-client\r\n"
            );
            ws.send(Frame::Binary(b"SSH-2.0-server\r\n".as_slice().into()))
                .await?;
            let mut reply = [0u8; 16];
            stream.read_exact(&mut reply).await?;
            assert_eq!(&reply, b"SSH-2.0-server\r\n");
            drop(stream);
            assert_eq!(ws.next().await.unwrap()?.into_text()?, "eof");
            anyhow::Ok(())
        };
        let outcome = tokio::time::timeout(Duration::from_secs(12), exercise).await;
        db.drop().await?;
        outcome?
    }
}
