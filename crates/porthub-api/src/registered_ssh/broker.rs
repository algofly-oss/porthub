use super::*;
use axum::{
    extract::ws::{Message, WebSocket, WebSocketUpgrade},
    response::Response,
};
use std::{
    collections::{HashMap, VecDeque},
    future::Future,
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
    time::Duration,
};
use tokio::sync::{mpsc, watch, Mutex as AsyncMutex, Semaphore};
use tokio_util::sync::CancellationToken;
#[path = "sharing.rs"]
pub(super) mod sharing;
const REPLAY: usize = 1024 * 1024;
pub enum Input {
    Bytes(Vec<u8>),
    Resize(u16, u16),
    Image(super::image_paste::Upload),
    TmuxStatus(tokio::sync::oneshot::Sender<bool>),
    TmuxScroll(i16, tokio::sync::oneshot::Sender<bool>),
    File(super::file_upload::Request),
}
pub struct Process {
    pub input: mpsc::Sender<Input>,
    pub output: mpsc::Receiver<Vec<u8>>,
    pub cancel: CancellationToken,
    pub exited: Arc<AtomicBool>,
}
#[derive(Clone, Copy)]
enum DeviceAttributesKind {
    Primary,
    Secondary,
}

#[derive(Default)]
struct DeviceAttributes {
    prefix: [u8; 5],
    length: usize,
    pending: [bool; 2],
}

impl DeviceAttributes {
    const QUERIES: [(&'static [u8], DeviceAttributesKind); 5] = [
        (b"\x1b[c", DeviceAttributesKind::Primary),
        (b"\x1b[0c", DeviceAttributesKind::Primary),
        (b"\x1bZ", DeviceAttributesKind::Primary),
        (b"\x1b[>c", DeviceAttributesKind::Secondary),
        (b"\x1b[>0c", DeviceAttributesKind::Secondary),
    ];

    fn observe(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            if byte == 0x1b {
                self.prefix[0] = byte;
                self.length = 1;
            } else if self.length != 0 {
                self.prefix[self.length] = byte;
                self.length += 1;
                let current = &self.prefix[..self.length];
                if let Some((_, kind)) = Self::QUERIES.iter().find(|(query, _)| *query == current) {
                    self.pending[*kind as usize] = true;
                    self.length = 0;
                } else if !Self::QUERIES.iter().any(|(query, _)| query.starts_with(current)) {
                    self.length = 0;
                }
            }
        }
    }

    fn reply(bytes: &[u8]) -> Option<DeviceAttributesKind> {
        let body = bytes.strip_prefix(b"\x1b[")?.strip_suffix(b"c")?;
        let (&marker, parameters) = body.split_first()?;
        if parameters.is_empty() || !parameters.iter().all(|b| b.is_ascii_digit() || *b == b';') {
            return None;
        }
        match marker {
            b'?' => Some(DeviceAttributesKind::Primary),
            b'>' => Some(DeviceAttributesKind::Secondary),
            _ => None,
        }
    }
}

struct Session {
    id: Uuid,
    owner: ObjectId,
    profile: ObjectId,
    machine: Option<ObjectId>,
    scope: vault::Scope,
    name: String,
    machine_name: String,
    created: i64,
    request: Option<Uuid>,
    workspace: Uuid,
    login_token: String,
    share: Mutex<Option<Arc<sharing::Share>>>,
    dimensions: watch::Sender<(u16,u16)>,
    viewports: Mutex<Vec<(Uuid, (u16, u16))>>,
    device_attributes: Mutex<DeviceAttributes>,
    input: mpsc::Sender<Input>,
    cancel: CancellationToken,
    image_slot: Semaphore,
    tmux_slot: Semaphore,
    revoked: AtomicBool,
    exited: Arc<AtomicBool>,
    history: Mutex<(u64, VecDeque<u8>)>,
    changed: watch::Sender<u64>,
    typing: watch::Sender<Option<Typing>>,
}
#[derive(Clone)]
struct Typing { id: Uuid, name: String, at: std::time::Instant }
impl Typing {
    fn frame(value: Option<&Self>) -> Value {
        match value.filter(|value| value.at.elapsed() < Duration::from_secs(2)) {
            Some(value) => json!({"type":"typing","participantId":value.id,"name":value.name}),
            None => json!({"type":"typing","participantId":null}),
        }
    }
}
#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Viewport {
    Resize { cols: u16, rows: u16 },
    UpdateViewport { cols: u16, rows: u16 },
    ReleaseViewport,
}

impl Session {
    fn typed(&self, id: Uuid, name: &str) {
        self.typing.send_if_modified(|last| {
            if last.as_ref().is_some_and(|last| last.id == id && last.at.elapsed() < Duration::from_millis(300)) { return false; }
            *last = Some(Typing { id, name: name.chars().take(48).collect(), at: std::time::Instant::now() });
            true
        });
    }
    fn viewport(&self, viewer: Uuid, event: Viewport) -> bool {
        let mut viewports = self.viewports.lock().unwrap();
        match event {
            Viewport::Resize { cols, rows } if size(cols, rows) => {
                viewports.retain(|(id, _)| *id != viewer);
                viewports.push((viewer, (cols, rows)));
            }
            Viewport::UpdateViewport { cols, rows } if size(cols, rows) => {
                // Keyboard and window resizes update this viewer in place. Only a claim
                // may move a viewer to the end of the list and take control of the PTY.
                let Some((_, dimensions)) = viewports.iter_mut().find(|(id, _)| *id == viewer) else {
                    return true;
                };
                *dimensions = (cols, rows);
            }
            Viewport::ReleaseViewport => viewports.retain(|(id, _)| *id != viewer),
            _ => return false,
        }
        if let Some(&(_, (cols, rows))) = viewports.last() {
            if *self.dimensions.borrow() != (cols, rows) {
                if self.input.try_send(Input::Resize(cols, rows)).is_err() {
                    return false;
                }
                self.dimensions.send_replace((cols, rows));
            }
        }
        true
    }

    fn retire(&self) {
        self.revoked.store(true, Ordering::Release);
        self.cancel.cancel();
    }
    fn close_frame(&self) -> axum::extract::ws::CloseFrame {
        if self.revoked.load(Ordering::Acquire) {
            axum::extract::ws::CloseFrame {
                code: 1008,
                reason: "SSH access revoked".into(),
            }
        } else if self.exited.load(Ordering::Acquire) {
            axum::extract::ws::CloseFrame {
                code: 1000,
                reason: "SSH session closed".into(),
            }
        } else {
            axum::extract::ws::CloseFrame {
                code: 1011,
                reason: "SSH transport disconnected".into(),
            }
        }
    }
    fn info(&self) -> Value {
        json!({"id":self.id,"workspaceId":self.workspace,"hostId":self.profile.to_hex(),"machineId":self.machine.map(|i|i.to_hex()),"username":self.name,"name":self.machine_name,"machineName":self.machine_name,"kind":"ssh","createdAt":store::datetime(self.created)})
    }
    fn viewer_input(&self, bytes: &[u8]) -> Result<bool, mpsc::error::TrySendError<Input>> {
        if let Some(kind) = DeviceAttributes::reply(bytes) {
            // All viewers see the same query. tmux consumes one reply, and
            // subsequent replies would become input in the attached pane.
            let mut attributes = self.device_attributes.lock().unwrap();
            let pending = &mut attributes.pending[kind as usize];
            if *pending {
                self.input.try_send(Input::Bytes(bytes.to_vec()))?;
                *pending = false;
            }
            return Ok(false);
        }
        self.input.try_send(Input::Bytes(bytes.to_vec()))?;
        Ok(true)
    }
    fn append(&self, bytes: &[u8]) {
        let mut h = self.history.lock().unwrap();
        self.device_attributes.lock().unwrap().observe(bytes);
        h.0 = h.0.saturating_add(bytes.len() as u64);
        let tail = &bytes[bytes.len().saturating_sub(REPLAY)..];
        let discard = (h.1.len() + tail.len()).saturating_sub(REPLAY);
        h.1.drain(..discard);
        h.1.extend(tail);
        self.changed.send_replace(h.0);
    }
}
pub struct Broker {
    store: sharing::Store,
    share_write: AsyncMutex<()>,
    sessions: Mutex<HashMap<Uuid, Arc<Session>>>,
    starts: [AsyncMutex<()>; 32],
    workspace_starts: [AsyncMutex<()>;32],
    slots: Arc<Semaphore>,
}
impl Default for Broker {
    fn default() -> Self {
        Self {
            store: Default::default(),
            share_write: Default::default(),
            sessions: Default::default(),
            starts: Default::default(),
            workspace_starts: Default::default(),
            slots: Arc::new(Semaphore::new(
                std::env::var("PORTHUB_TERMINAL_MAX_SESSIONS")
                    .ok()
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(128)
                    .clamp(1, 4096),
            )),
        }
    }
}
impl Broker {
    #[cfg(test)]
    pub(super) fn interrupt_transport(&self, id: Uuid) {
        if let Some(session) = self.sessions.lock().unwrap().get(&id) { session.cancel.cancel(); }
    }

    pub(super) fn acquire_slot(&self) -> ApiResult<tokio::sync::OwnedSemaphorePermit> {
        self.slots.clone().try_acquire_owned().map_err(|_| {
            ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "Terminal session capacity reached.",
            )
        })
    }
    pub fn revoke(&self, owner: ObjectId, id: ObjectId) {
        for s in self
            .sessions
            .lock()
            .unwrap()
            .values()
            .filter(|s| s.owner == owner && (s.scope.machines.contains(&id) || s.scope.virtual_hosts.iter().any(|b| b.child == id || b.provider == id)))
        {
            s.retire()
        }
    }
    pub fn revoke_owner(&self, owner: ObjectId) {
        for session in self
            .sessions
            .lock()
            .unwrap()
            .values()
            .filter(|s| s.owner == owner)
        {
            session.retire()
        }
    }
    pub fn revoke_profile(&self, owner: ObjectId, id: ObjectId) {
        for session in self
            .sessions
            .lock()
            .unwrap()
            .values()
            .filter(|s| s.owner == owner && s.scope.profiles.iter().any(|(pid, _)| *pid == id))
        {
            session.retire()
        }
    }
    fn find(&self, owner: ObjectId, id: Uuid) -> ApiResult<Arc<Session>> {
        self.sessions
            .lock()
            .unwrap()
            .get(&id)
            .filter(|s| s.owner == owner && !s.cancel.is_cancelled())
            .cloned()
            .ok_or_else(missing)
    }
}
fn size(cols: u16, rows: u16) -> bool {
    (1..=1000).contains(&cols) && (1..=1000).contains(&rows)
}
pub(super) async fn start(
    app: &Arc<App>,
    owner: ObjectId,
    profile: ObjectId,
    machine_id: Option<ObjectId>,
    name: String,
    machine_name: String,
    scope: vault::Scope,
    login_token: String,
    request: Option<Uuid>,
    workspace: Uuid,
    cols: u16,
    rows: u16,
    provider: impl Future<Output = ApiResult<Process>>,
) -> ApiResult<Json<Value>> {
    if !size(cols, rows) {
        return Err(ApiError::bad_request("Invalid terminal dimensions."));
    }
    let broker = &app.registered_shells;
    let stripe = request.unwrap_or_else(Uuid::new_v4).as_bytes()[0] as usize % broker.starts.len();
    let _guard = broker.starts[stripe].lock().await;
    let ws_stripe = workspace.as_bytes()[0] as usize % broker.workspace_starts.len();
    let _workspace_guard = broker.workspace_starts[ws_stripe].lock().await;
    let existing = broker.sessions.lock().unwrap().values().find(|s| {
        s.owner == owner && !s.cancel.is_cancelled() &&
        ((request.is_some() && s.request == request) || (s.workspace == workspace && s.profile == profile))
    }).cloned();
    if let Some(old) = existing {
        if old.profile != profile || old.workspace != workspace {
            return Err(ApiError::new(StatusCode::CONFLICT, "Session request already belongs to another SSH workspace."));
        }
        if old.scope.current(app, owner).await? {
            return Ok(Json(old.info()));
        }
        // PUT can rotate the profile before the broker's periodic check runs.
        old.retire();
    }
    let recovered = sharing::restore(app, owner, profile, workspace).await?;
    let slot = broker.acquire_slot()?;
    let process = provider.await?;
    // Publish under the same lock as credential changes and machine retirement.
    // Dropping the input sender closes the remote channel on failed admission.
    let admission = app.connection_lock.lock().await;
    if !scope.current(app, owner).await? {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "The SSH profile changed while connecting.",
        ));
    }
    let id = recovered.as_ref().and_then(|r| Uuid::parse_str(&r.session).ok()).unwrap_or_else(Uuid::new_v4);
    let (changed, _) = watch::channel(0);
    let s = Arc::new(Session {
        id,
        owner,
        profile,
        machine: machine_id,
        scope,
        name,
        machine_name,
        created: chrono::Utc::now().timestamp_millis(),
        request,
        workspace,
        login_token: login_token.clone(),
        share: Mutex::default(),
        viewports: Mutex::default(),
        device_attributes: Mutex::default(),
        dimensions: watch::channel((cols,rows)).0,
        input: process.input,
        cancel: process.cancel,
        image_slot: Semaphore::new(1),
        tmux_slot: Semaphore::new(1),
        exited: process.exited,
        revoked: AtomicBool::new(false),
        history: Mutex::new(Default::default()),
        changed,
        typing: watch::channel(None).0,
    });
    if let Some(record) = recovered {
        if broker.store.get(app, &record.token).await?.is_some() { sharing::attach(&s, record); }
    }
    let result = s.info();
    broker.sessions.lock().unwrap().insert(id, s.clone());
    drop(admission);
    let mut rx = process.output;
    let app = Arc::downgrade(app);
    tokio::spawn(async move {
        let _slot = slot;
        let mut recheck = tokio::time::interval(Duration::from_secs(15));
        recheck.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                _=s.cancel.cancelled()=>break,
                _=recheck.tick()=>{
                    let Some(app)=app.upgrade() else{break};
                    if !s.scope.current(&app,s.owner).await.unwrap_or(false) || !crate::auth::user_id(&app,&login_token).await.is_ok_and(|id|id.as_deref()==Some(s.owner.to_hex().as_str())){s.retire();break}
                },
                bytes=rx.recv()=>match bytes{Some(b)=>s.append(&b),None=>break}
            }
        }
        if let Some(app) = app.upgrade() {
            if s.exited.load(Ordering::Acquire) || s.revoked.load(Ordering::Acquire) {
                if sharing::forget(&app, &s).await.is_err() { tracing::warn!("Could not remove retired terminal share recovery record"); }
            }
            s.cancel.cancel();
            let mut sessions = app.registered_shells.sessions.lock().unwrap();
            if sessions.get(&id).is_some_and(|current| Arc::ptr_eq(current, &s)) { sessions.remove(&id); }
        } else { s.cancel.cancel(); }
    });
    Ok(Json(result))
}
pub(super) async fn list(State(app): State<Arc<App>>, h: HeaderMap) -> ApiResult<Json<Value>> {
    let owner = owner(&app, &h).await?;
    let mut list = app
        .registered_shells
        .sessions
        .lock()
        .unwrap()
        .values()
        .filter(|s| s.owner == owner && !s.cancel.is_cancelled())
        .map(|s| s.info())
        .collect::<Vec<_>>();
    list.sort_by(|a, b| a["createdAt"].as_str().cmp(&b["createdAt"].as_str()));
    Ok(Json(json!({"sessions":list})))
}
pub(super) async fn close(
    State(app): State<Arc<App>>,
    h: HeaderMap,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let owner = owner(&app, &h).await?;
    if let Ok(session) = app.registered_shells.find(owner, id) {
        sharing::forget(&app, &session).await?;
        session.exited.store(true, Ordering::Release);
        session.cancel.cancel();
    } else {
        sharing::forget_id(&app, owner, id).await?;
    }
    Ok(StatusCode::NO_CONTENT)
}
pub(super) async fn tmux_status(
    State(app): State<Arc<App>>,
    h: HeaderMap,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Value>> {
    let owner = owner(&app, &h).await?;
    let session = app.registered_shells.find(owner, id)?;
    if !session.scope.current(&app, owner).await? { return Err(missing()); }
    let _slot = session.tmux_slot.try_acquire().map_err(|_| unavailable())?;
    let (reply, result) = tokio::sync::oneshot::channel();
    session.input.try_send(Input::TmuxStatus(reply)).map_err(|_| unavailable())?;
    let active = tokio::select! {
        _ = session.cancel.cancelled() => false,
        result = tokio::time::timeout(Duration::from_secs(4), result) => result.ok().and_then(Result::ok).unwrap_or(false),
    };
    Ok(Json(json!({"active":active})))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Scroll { lines: i16 }
pub(super) async fn scroll_tmux(State(app): State<Arc<App>>, h: HeaderMap, Path(id): Path<Uuid>, Json(req): Json<Scroll>) -> ApiResult<Json<Value>> {
    let owner = owner(&app, &h).await?;
    let session = app.registered_shells.find(owner, id)?;
    if !session.scope.current(&app, owner).await? { return Err(missing()); }
    scroll_session(&session, req.lines).await
}
async fn scroll_session(session: &Session, lines: i16) -> ApiResult<Json<Value>> {
    if lines == 0 || !(-120..=120).contains(&lines) { return Err(ApiError::bad_request("Invalid scroll distance.")); }
    let _slot = session.tmux_slot.try_acquire().map_err(|_| unavailable())?;
    let (reply, result) = tokio::sync::oneshot::channel();
    session.input.try_send(Input::TmuxScroll(lines, reply)).map_err(|_| unavailable())?;
    let handled = tokio::select! {
        _ = session.cancel.cancelled() => false,
        result = tokio::time::timeout(Duration::from_secs(4), result) => result.ok().and_then(Result::ok).unwrap_or(false),
    };
    Ok(Json(json!({"handled":handled})))
}
pub(super) async fn paste_image(
    State(app): State<Arc<App>>,
    Path(id): Path<Uuid>,
    request: axum::extract::Request,
) -> ApiResult<Json<Value>> {
    let owner = owner(&app, request.headers()).await?;
    let session = app.registered_shells.find(owner,id)?;
    if !session.scope.current(&app,owner).await? {return Err(missing());}
    stage_image(&session, request).await
}

pub(super) async fn workspace(
    State(app): State<Arc<App>>, Path(id): Path<Uuid>, headers: HeaderMap,
    Json(operation): Json<super::workspace::Operation>,
) -> ApiResult<Json<Value>> {
    let owner = owner(&app, &headers).await?;
    let session = app.registered_shells.find(owner, id)?;
    if !session.scope.current(&app, owner).await? { return Err(missing()); }
    static REQUESTS: Semaphore = Semaphore::const_new(32);
    let _slot = REQUESTS.try_acquire().map_err(|_| unavailable())?;
    let (reply, result) = tokio::sync::oneshot::channel();
    session.input.try_send(Input::File(super::file_upload::Request {
        actor: "owner".into(), command: super::file_upload::Command::Workspace(operation), reply,
    })).map_err(|_| unavailable())?;
    let result = tokio::select! {
        _ = session.cancel.cancelled() => return Err(unavailable()),
        result = tokio::time::timeout(Duration::from_secs(40), result) =>
            result.map_err(|_| ApiError::bad_request("File operation timed out"))?.map_err(|_| unavailable())?,
    };
    result.map(Json).map_err(|message| ApiError::bad_request(&message))
}

pub(super) async fn upload_file(
    State(app): State<Arc<App>>, Path(id): Path<Uuid>, request: axum::extract::Request,
) -> ApiResult<Json<Value>> {
    let owner = owner(&app, request.headers()).await?;
    let session = app.registered_shells.find(owner, id)?;
    if !session.scope.current(&app, owner).await? { return Err(missing()); }
    transfer_file(&session, "owner".into(), request).await
}
async fn transfer_file(session: &Session, actor: String, request: axum::extract::Request) -> ApiResult<Json<Value>> {
    use super::file_upload::{Command, Request, CHUNK};
    static REQUESTS: Semaphore = Semaphore::const_new(16);
    let _slot = REQUESTS.try_acquire().map_err(|_| ApiError::new(StatusCode::TOO_MANY_REQUESTS, "Uploads are busy. Try again shortly."))?;
    let query: HashMap<String,String> = url::form_urlencoded::parse(request.uri().query().unwrap_or("").as_bytes()).into_owned().collect();
    let bytes = tokio::time::timeout(Duration::from_secs(120), axum::body::to_bytes(request.into_body(), CHUNK)).await
        .map_err(|_| ApiError::bad_request("Upload timed out"))?
        .map_err(|_| ApiError::new(StatusCode::PAYLOAD_TOO_LARGE, "Upload chunk is too large"))?;
    let id = || query.get("id").and_then(|id|Uuid::parse_str(id).ok()).ok_or_else(||ApiError::bad_request("Invalid upload ID"));
    let command = match query.get("action").map(String::as_str) {
        Some("begin") => Command::Begin(serde_json::from_slice(&bytes).map_err(|_|ApiError::bad_request("Invalid upload details"))?),
        Some("chunk") => Command::Chunk(id()?, query.get("part").and_then(|part|part.parse().ok()).ok_or_else(||ApiError::bad_request("Invalid upload part"))?, bytes),
        Some("finish") => Command::Finish(id()?),
        Some("cancel") => Command::Cancel(id()?),
        _ => return Err(ApiError::bad_request("Invalid upload action")),
    };
    let (reply, result) = tokio::sync::oneshot::channel();
    session.input.try_send(Input::File(Request { actor, command, reply })).map_err(|_|unavailable())?;
    let result = tokio::select! {
        _ = session.cancel.cancelled() => return Err(unavailable()),
        result = tokio::time::timeout(Duration::from_secs(180),result) => result.map_err(|_|ApiError::bad_request("File transfer timed out"))?.map_err(|_|unavailable())?,
    };
    result.map(Json).map_err(|message|ApiError::bad_request(&message))
}

async fn stage_image(session: &Session, request: axum::extract::Request) -> ApiResult<Json<Value>> {
    static UPLOADS: Semaphore = Semaphore::const_new(4);
    let busy = || ApiError::new(StatusCode::TOO_MANY_REQUESTS,"An image is already uploading. Try again shortly.");
    let _global = UPLOADS.try_acquire().map_err(|_|busy())?;
    let _session = session.image_slot.try_acquire().map_err(|_|busy())?;
    let bytes = tokio::time::timeout(Duration::from_secs(120),axum::body::to_bytes(request.into_body(),super::image_paste::LIMIT)).await
        .map_err(|_|ApiError::bad_request("Image upload timed out."))?
        .map_err(|_|ApiError::new(StatusCode::PAYLOAD_TOO_LARGE,"Images must be 50 MB or smaller."))?;
    let extension = super::image_paste::extension(&bytes).map_err(|e|ApiError::bad_request(&e.to_string()))?;
    let (reply, result) = tokio::sync::oneshot::channel();
    session.input.try_send(Input::Image(super::image_paste::Upload {bytes,extension,reply})).map_err(|_|unavailable())?;
    let path = tokio::select! {
        _ = session.cancel.cancelled() => return Err(unavailable()),
        result = tokio::time::timeout(Duration::from_secs(180),result) => result.map_err(|_|ApiError::bad_request("Image transfer timed out."))?.map_err(|_|unavailable())?.map_err(|e|ApiError::bad_request(&e))?,
    };
    // The browser pastes only after successful transfer, never executing a shell command.
    Ok(Json(json!({"path":path})))
}
pub(super) async fn stream(
    State(app): State<Arc<App>>,
    h: HeaderMap,
    Path(id): Path<Uuid>,
    ws: WebSocketUpgrade,
) -> ApiResult<Response> {
    let owner = owner(&app, &h).await?;
    let s = app.registered_shells.find(owner, id)?;
    if !s.scope.current(&app, owner).await? {
        return Err(missing());
    }
    Ok(ws
        .max_message_size(65536)
        .max_frame_size(65536)
        .on_upgrade(move |ws| viewer(app, h, s, ws)))
}
async fn viewer(app: Arc<App>, h: HeaderMap, s: Arc<Session>, mut ws: WebSocket) {
    let viewer_id = Uuid::new_v4();
    let user = crate::auth::current_user(&app, &h).await.unwrap_or_default();
    let display_name = ["name", "display_name", "username"].iter()
        .find_map(|key| user.get_str(*key).ok().filter(|value| !value.trim().is_empty()))
        .unwrap_or("Owner").to_owned();
    let mut typing = s.typing.subscribe();
    let mut changes = s.changed.subscribe();
    let mut dimensions = s.dimensions.subscribe();
    let mut last_size = *dimensions.borrow_and_update();
    let mut auth = tokio::time::interval(Duration::from_secs(15));
    auth.tick().await;
    let (mut cursor, replay) = {
        let h = s.history.lock().unwrap();
        (h.0, h.1.iter().copied().collect::<Vec<u8>>())
    };
    let truncated = cursor > replay.len() as u64;
    if ws
        .send(Message::Text(
            json!({"type":"ready","participantId":viewer_id,"truncated":truncated,"replay":!replay.is_empty(),"viewportRelease":true,"viewportUpdates":true,"cols":last_size.0,"rows":last_size.1})
                .to_string()
                .into(),
        ))
        .await
        .is_err()
    {
        return;
    }
    if !replay.is_empty()
        && (s.revoked.load(Ordering::Acquire)
            || ws.send(Message::Binary(replay.into())).await.is_err())
    {
        return;
    }
    loop {
        changes.borrow_and_update();
        let revoked = s.revoked.load(Ordering::Acquire);
        let (end, output) = {
            let h = s.history.lock().unwrap();
            let floor = h.0 - h.1.len() as u64;
            let skip = cursor.saturating_sub(floor) as usize;
            (h.0, h.1.iter().skip(skip).copied().collect::<Vec<u8>>())
        };
        let (cols, rows) = *dimensions.borrow_and_update();
        if !revoked && last_size != (cols, rows) {
            last_size = (cols, rows);
            if ws.send(Message::Text(json!({"type":"size","cols":cols,"rows":rows}).to_string().into())).await.is_err() {
                break;
            }
        }
        if !revoked && !output.is_empty() && ws.send(Message::Binary(output.into())).await.is_err()
        {
            break;
        }
        cursor = end;
        if s.cancel.is_cancelled() {
            // Output may have arrived while the preceding frame was being sent.
            if !revoked && *changes.borrow() != end {
                continue;
            }
            let _ = ws.send(Message::Close(Some(s.close_frame()))).await;
            break;
        }
        tokio::select! {
            biased;
            _=s.cancel.cancelled()=>continue,
            _=auth.tick()=>{if owner(&app,&h).await.ok()!=Some(s.owner){
                let _=ws.send(Message::Close(Some(axum::extract::ws::CloseFrame{code:1008,reason:"Login expired".into()}))).await;break
            }if !s.scope.current(&app,s.owner).await.unwrap_or(false){s.retire();continue}},
            r=dimensions.changed()=>{if r.is_err(){break}},
            r=changes.changed()=>{if r.is_err(){break}},
            r=typing.changed()=>{
                if r.is_err(){break}
                let frame = Typing::frame(typing.borrow_and_update().as_ref());
                if ws.send(Message::Text(frame.to_string().into())).await.is_err(){break}
            },
            frame=ws.recv()=>match frame {
                Some(Ok(Message::Binary(b)))=>if !b.is_empty() {
                    match s.viewer_input(&b) {
                        Ok(true) => s.typed(viewer_id, &display_name),
                        Ok(false) => {},
                        Err(_) if s.input.is_closed() => { s.cancel.cancel(); continue; }
                        Err(_) => break,
                    }
                },
                Some(Ok(Message::Text(t))) => {
                    let Ok(event) = serde_json::from_str(&t) else { break; };
                    if !s.viewport(viewer_id, event) { break; }
                }
                Some(Ok(Message::Ping(_)|Message::Pong(_)))=>{},_=>break
            }
        }
    }
    s.viewport(viewer_id, Viewport::ReleaseViewport);
}

#[cfg(test)]
mod tests {
    use super::*;
    fn test_session() -> (Session, mpsc::Receiver<Input>) {
        let (input, rx) = mpsc::channel(16);
        let (changed, _) = watch::channel(0);
        let session = Session {
            image_slot: Semaphore::new(1),
        tmux_slot: Semaphore::new(1),
            id: Uuid::new_v4(),
            owner: ObjectId::new(),
            profile: ObjectId::new(),
            machine: None,
            scope: vault::Scope {
                profiles: vec![],
                machines: vec![],
                virtual_hosts: vec![],
            },
            name: "u".into(),
            machine_name: "fixture".into(),
            created: 0,
            request: None,
            workspace: Uuid::new_v4(),
            login_token: String::new(),
            share: Mutex::default(),
            viewports: Mutex::default(),
            device_attributes: Mutex::default(),
            dimensions: watch::channel((80,24)).0,
            input,
            cancel: CancellationToken::new(),
            exited: Arc::default(),
            revoked: AtomicBool::new(false),
            history: Default::default(),
            changed,
            typing: watch::channel(None).0,
        };
        (session, rx)
    }

    #[test]
    fn device_attributes_replies_are_forwarded_once_per_live_query() {
        let (session, mut input) = test_session();
        let primary = b"\x1b[?1;2c";
        let secondary = b"\x1b[>0;276;0c";
        assert!(matches!(session.viewer_input(primary), Ok(false)));
        assert!(input.try_recv().is_err());

        for _ in 0..2 {
            // tmux queries both attributes on attach, and SSH may split a query.
            session.append(b"\x1b[?1049h\x1b[");
            session.append(b"c\x1b[>");
            session.append(b"0c");
            for reply in [primary.as_slice(), secondary.as_slice()] {
                for _ in 0..2 {
                    assert!(matches!(session.viewer_input(reply), Ok(false)));
                }
                assert!(matches!(input.try_recv(), Ok(Input::Bytes(bytes)) if bytes == reply));
                assert!(input.try_recv().is_err());
            }
        }

        session.append(b"\r\nshell$ ");
        assert!(matches!(session.viewer_input(b"echo ok\r"), Ok(true)));
        assert!(matches!(input.try_recv(), Ok(Input::Bytes(bytes)) if bytes == b"echo ok\r"));
    }

    #[test]
    fn keyboard_resize_follows_active_viewer_without_reclaiming_the_pty() {
        use Viewport::*;
        let (session, mut sizes) = test_session();
        let phone = Uuid::new_v4();
        let desktop = Uuid::new_v4();
        assert!(session.viewport(phone, Resize { cols: 40, rows: 35 }));
        assert!(session.viewport(phone, UpdateViewport { cols: 40, rows: 16 }));
        assert!(session.viewport(phone, UpdateViewport { cols: 40, rows: 35 }));
        assert!(session.viewport(desktop, Resize { cols: 120, rows: 50 }));
        assert!(session.viewport(phone, UpdateViewport { cols: 40, rows: 20 }));
        assert!(session.viewport(desktop, ReleaseViewport));
        assert!(session.viewport(phone, ReleaseViewport));
        assert!(session.viewport(phone, UpdateViewport { cols: 40, rows: 10 }));
        for expected in [(40,35), (40,16), (40,35), (120,50), (40,20)] {
            assert!(matches!(sizes.try_recv(), Ok(Input::Resize(c,r)) if (c,r) == expected));
        }
        assert!(sizes.try_recv().is_err());
    }

    #[test]
    fn replay_retains_exact_order_at_and_beyond_the_byte_limit() {
        let (session, _rx) = test_session();
        let mut notices = session.typing.subscribe();
        let author = Uuid::new_v4();
        session.typed(author, "Sam");
        assert!(notices.has_changed().unwrap());
        assert_eq!(Typing::frame(notices.borrow_and_update().as_ref())["name"], "Sam");
        session.typed(author, "Sam");
        assert!(!notices.has_changed().unwrap(), "Repeated typing is throttled");
        session.typed(Uuid::new_v4(), "Alex");
        assert!(notices.has_changed().unwrap(), "A different writer is visible immediately");
        assert_eq!(Typing::frame(Some(&Typing { id: author, name: "Sam".into(), at: std::time::Instant::now() - Duration::from_secs(3) }))["participantId"], Value::Null);
        session.append(&[1, 2]);
        session.append(&vec![3; REPLAY]);
        session.append(&[4, 5]);
        let h = session.history.lock().unwrap();
        assert_eq!(h.0, REPLAY as u64 + 4);
        assert_eq!(h.1.len(), REPLAY);
        assert!(h.1.iter().take(REPLAY - 2).all(|v| *v == 3));
        assert!(h.1.iter().rev().take(2).copied().eq([5, 4]));
    }
}
