//! Machine-authenticated, ephemeral TCP forwarding through the existing gateway.
//! A ticket is scoped to a fixed peer and endpoint, and can only be claimed once.
mod policy;
pub mod inference;

use crate::{
    domain::machine_client,
    error::{ApiError, ApiResult},
    App,
};
use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Path, Query, State,
    },
    http::{HeaderMap, StatusCode},
    response::Response,
    routing::get,
    Router,
};
use futures_util::{SinkExt, StreamExt};
use mongodb::bson::oid::ObjectId;
use porthub_mesh::peer_forward::{Assignment, Ready, Request, HEADER, PATH};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{sync::oneshot, time::Instant};
use uuid::Uuid;
#[cfg(all(test, target_os = "linux"))]
mod tests;

const SETUP: Duration = Duration::from_secs(30);
const LEASE: Duration = Duration::from_secs(2);
struct Pending {
    source: ObjectId,
    target: ObjectId,
    owner: ObjectId,
    assignment: Assignment,
    expires: Instant,
    offered: Option<Instant>,
    ready: Option<oneshot::Sender<Result<WebSocket, String>>>,
}
#[derive(Default)]
pub struct Hub(Mutex<HashMap<Uuid, Pending>>);
impl Hub {
    pub(crate) fn wants_delivery(&self, id: &str) -> bool {
        let Ok(id) = ObjectId::parse_str(id) else {
            return false;
        };
        let now = Instant::now();
        self.0.lock().unwrap().values().any(|p| {
            p.target == id
                && p.ready.is_some()
                && p.expires > now
                && p.offered.is_none_or(|at| at <= now)
        })
    }
    pub(crate) fn deliver(&self, id: &str, headers: &mut HeaderMap) {
        let Ok(id) = ObjectId::parse_str(id) else {
            return;
        };
        let now = Instant::now();
        let mut pending = self.0.lock().unwrap();
        if let Some((ticket, p)) = pending.iter_mut().find(|(_, p)| {
            p.target == id
                && p.ready.is_some()
                && p.expires > now
                && p.offered.is_none_or(|at| at <= now)
        }) {
            headers.insert(HEADER, ticket.to_string().parse().expect("UUID header"));
            p.offered = Some(now + LEASE);
        }
    }
}
struct Ticket(Arc<App>, Uuid);
impl Drop for Ticket {
    fn drop(&mut self) {
        self.0.peer_forwards.0.lock().unwrap().remove(&self.1);
    }
}
fn credential(headers: &HeaderMap) -> ApiResult<(String, String)> {
    let id = headers
        .get("x-porthub-machine-id")
        .and_then(|v| v.to_str().ok());
    let token = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    match (id, token) {
        (Some(id), Some(token)) => Ok((id.into(), token.into())),
        _ => Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "Enrolled machine authentication required",
        )),
    }
}
pub fn router() -> Router<Arc<App>> {
    Router::new()
        .route(PATH, get(start))
        .route(&format!("{PATH}/{{ticket}}"), get(claim))
}
async fn start(
    State(app): State<Arc<App>>,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    headers: HeaderMap,
    Query(request): Query<Request>,
    ws: WebSocketUpgrade,
) -> ApiResult<Response> {
    if !request.valid() {
        return Err(ApiError::bad_request("Invalid forward endpoint"));
    }
    let (id, token) = credential(&headers)?;
    let source = machine_client::authenticate(&app, &id, &token).await?;
    crate::device::Proof::get(&uri, &headers)
        .check(&app, &source)
        .await?;
    let permit = policy::resolve(&app, &source, &request).await?;
    permit.check(&app, &token).await?;
    let ticket = Uuid::new_v4();
    let (ready, rx) = oneshot::channel();
    {
        let mut entries = app.peer_forwards.0.lock().unwrap();
        if entries.len() >= 256
            || entries
                .values()
                .filter(|p| p.source == permit.source)
                .count()
                >= 8
        {
            return Err(ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "Too many active forwards",
            ));
        }
        entries.insert(
            ticket,
            Pending {
                source: permit.source,
                target: permit.target,
                owner: permit.owner,
                assignment: Assignment {
                    listen: request.listen_on_peer,
                    address: request.address,
                },
                expires: Instant::now() + SETUP,
                offered: None,
                ready: Some(ready),
            },
        );
    }
    let guard = Ticket(app.clone(), ticket);
    Ok(ws.max_message_size(65536).max_frame_size(65536).on_upgrade(move |mut origin| async move {
        let _guard = guard;
        let target = permit.target.to_hex();
        app.config_signals.changed(&target);
        let mut retry = tokio::time::interval(LEASE);
        let wait = async {
            tokio::pin!(rx);
            loop {
                tokio::select! {
                    result = &mut rx => return result.ok(),
                    _ = retry.tick() => app.config_signals.changed(&target),
                    frame = origin.recv() => match frame {
                        Some(Ok(Message::Ping(_) | Message::Pong(_))) => {},
                        _ => return None,
                    }
                }
            }
        };
        let other = tokio::time::timeout(SETUP,wait).await.ok().flatten();
        let other = match other {
            Some(Ok(socket)) => socket,
            other => {
            let _ = origin.send(Message::Text(serde_json::json!({"ready":false,"error":other.and_then(Result::err).unwrap_or_else(||"Peer did not accept forwarding. Check its agent version and private-network feature.".into())}).to_string().into())).await;
            return;
            }
        };
        if permit.check(&app,&token).await.is_err() {return;}
        if origin.send(Message::Text("{\"ready\":true}".into())).await.is_err() {return;}
        let mut policy_timer = tokio::time::interval(Duration::from_secs(5));
        let (origin_tx, origin_rx) = origin.split();
        let (other_tx, other_rx) = other.split();
        let transfer = async {
            tokio::select! {
                _ = relay(origin_rx, other_tx) => {},
                _ = relay(other_rx, origin_tx) => {},
            }
        };
        tokio::pin!(transfer);
        loop {
            tokio::select! {
                _ = policy_timer.tick() => if permit.check(&app,&token).await.is_err() {break},
                _ = &mut transfer => break,
            }
        }
        // Dropping both sockets releases the CLI and its peer's TCP listener.
    }))
}
async fn relay(
    mut source: futures_util::stream::SplitStream<WebSocket>,
    mut target: futures_util::stream::SplitSink<WebSocket, Message>,
) {
    while let Some(Ok(message)) = source.next().await {
        match message {
            Message::Binary(data) => {
                if !matches!(
                    tokio::time::timeout(
                        Duration::from_secs(30),
                        target.send(Message::Binary(data))
                    )
                    .await,
                    Ok(Ok(()))
                ) {
                    return;
                }
            }
            Message::Ping(_) | Message::Pong(_) => {}
            _ => return,
        }
    }
}
async fn claim(
    State(app): State<Arc<App>>,
    Path(ticket): Path<Uuid>,
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> ApiResult<Response> {
    let (id, token) = credential(&headers)?;
    let machine = machine_client::authenticate(&app, &id, &token).await?;
    crate::device::Proof::get(&uri, &headers)
        .check(&app, &machine)
        .await?;
    let missing = || {
        ApiError::new(
            StatusCode::NOT_FOUND,
            "Forward request expired or already claimed",
        )
    };
    let (assignment, ready) = {
        let mut entries = app.peer_forwards.0.lock().unwrap();
        let p = entries.get_mut(&ticket).ok_or_else(missing)?;
        if p.target.to_hex() != id
            || machine.get_object_id("user_id").ok() != Some(p.owner)
            || p.expires <= Instant::now()
            || p.offered.is_none()
        {
            return Err(missing());
        }
        (p.assignment.clone(), p.ready.take().ok_or_else(missing)?)
    };
    Ok(ws
        .max_message_size(65536)
        .max_frame_size(65536)
        .on_upgrade(move |mut socket| async move {
            let setup = async {
                socket
                    .send(Message::Text(
                        serde_json::to_string(&assignment)
                            .expect("assignment")
                            .into(),
                    ))
                    .await
                    .ok()?;
                loop {
                    match socket.recv().await?.ok()? {
                        Message::Text(text) => {
                            let reply: Ready = serde_json::from_str(&text).ok()?;
                            return Some(if reply.ready && reply.error.is_none() {
                                Ok(())
                            } else {
                                Err(reply
                                    .error
                                    .unwrap_or_else(|| "Peer rejected forward".into())
                                    .chars()
                                    .take(512)
                                    .collect())
                            });
                        }
                        Message::Ping(_) | Message::Pong(_) => {}
                        _ => return None,
                    }
                }
            };
            if let Ok(Some(result)) = tokio::time::timeout(SETUP, setup).await {
                let _ = ready.send(result.map(|()| socket));
            }
        }))
}
