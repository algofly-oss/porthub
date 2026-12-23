//! Core-only inference broker. The executor supplies the persisted gateway owner
//! and machine pin. No public route accepts these headers or a TCP destination.
use super::*;
use crate::{domain::private_names, store};
use axum::{
    body::Body,
    extract::Request as HttpRequest,
    http::{header, Method},
    response::IntoResponse,
};
use futures_util::TryStreamExt;
use hyper_util::rt::TokioIo;
use mongodb::bson::{doc, Document};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    sync::{mpsc, OnceCell},
};

type Sender = mpsc::Sender<DuplexStream>;
#[derive(Clone, PartialEq, Eq, Hash)]
struct Target {
    owner: ObjectId,
    machine: ObjectId,
    fingerprint: String,
    port: u16,
}
#[derive(Default)]
struct Pool(Mutex<HashMap<Target, Arc<OnceCell<Sender>>>>);
#[derive(Clone)]
struct Broker {
    app: Arc<App>,
    pool: Arc<Pool>,
}
fn denied() -> ApiError {
    ApiError::new(
        StatusCode::FORBIDDEN,
        "Private inference provider unavailable to this account",
    )
}
fn offline() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "Private inference worker unavailable",
    )
}
fn select(
    owner: ObjectId,
    host: &str,
    port: u16,
    suffix: &str,
    machines: &[Document],
    peers: &[Document],
) -> Option<Target> {
    let names = private_names::assign(machines, peers);
    let mut matches = peers.iter().filter(|p| {
        let id = store::id(p.get("_id"));
        p.get_str("ip") == Ok(host)
            || names
                .primary
                .get(&id)
                .into_iter()
                .chain(names.aliases.get(&id).into_iter().flatten())
                .any(|n| host.eq_ignore_ascii_case(&format!("{n}.{suffix}")))
    });
    let peer = matches.next()?;
    if matches.next().is_some()
        || port < 1024
        || peer.get_object_id("workspace_id").ok() != Some(owner)
        || peer.get_object_id("owner_id").ok() != Some(owner)
        || peer.get_bool("enabled") != Ok(true)
        || store::string(peer, "credential_hash").is_empty()
    {
        return None;
    }
    let machine = peer.get_object_id("machine_id").ok()?;
    let row = machines
        .iter()
        .find(|m| m.get_object_id("_id").ok() == Some(machine))?;
    if row.get_object_id("user_id").ok() != Some(owner)
        || row.get_bool("enabled") == Ok(false)
        || row.get_bool("private_owner_revoked") == Ok(true)
        || row.get_bool("deletion_pending") == Ok(true)
        || row.contains_key("native_deletion")
        || row.get_str("kind") == Ok("virtual_host")
    {
        return None;
    }
    let fingerprint = peer.get_str("fingerprint").ok()?.to_owned();
    if fingerprint.is_empty() {
        return None;
    }
    Some(Target {
        owner,
        machine,
        fingerprint,
        port,
    })
}
async fn resolve(app: &App, owner: ObjectId, host: &str, port: u16) -> ApiResult<Target> {
    // Resolve against the full workspace before filtering owned machines. Otherwise
    // a name collision with another member could silently select the wrong worker.
    let users = app.collection("users");
    let user=users
        .find_one(doc! {"_id":owner,"role":"admin","account_deletion":{"$exists":false},"enabled":{"$ne":false}})
        .projection(doc! {"_id":1});
    let rows = app.collection("machines");
    let machines=rows.find(doc!{"user_id":owner}).projection(doc!{"name":1,"aliases":1,"hostname":1,"user_id":1,"kind":1,"enabled":1,"private_owner_revoked":1,"deletion_pending":1,"native_deletion":1});
    let private = app.collection("private_peers");
    let peers=private.find(doc!{"workspace_id":owner}).projection(doc!{"workspace_id":1,"owner_id":1,"machine_id":1,"ip":1,"enabled":1,"alias":1,"hostname":1,"created_at":1,"credential_hash":1,"fingerprint":1});
    let networks = app.collection("private_networks");
    let network = networks.find_one(doc! {"_id":owner.to_hex()});
    let (user, machines, peers, network) = tokio::try_join!(
        async { user.await },
        async { machines.await?.try_collect::<Vec<_>>().await },
        async { peers.await?.try_collect::<Vec<_>>().await },
        async { network.await }
    )?;
    user.ok_or_else(denied)?;
    let suffix = network
        .as_ref()
        .and_then(|n| n.get_str("dns_suffix").ok())
        .unwrap_or("phub");
    select(owner, host, port, suffix, &machines, &peers).ok_or_else(denied)
}

async fn dial(app: &Arc<App>, target: &Target) -> ApiResult<WebSocket> {
    let ticket = Uuid::new_v4();
    let (tx, mut rx) = oneshot::channel();
    {
        let mut entries = app.peer_forwards.0.lock().unwrap();
        if entries.len() >= 256 {
            return Err(offline());
        }
        entries.insert(
            ticket,
            Pending {
                source: target.machine,
                target: target.machine,
                owner: target.owner,
                assignment: Assignment {
                    listen: false,
                    address: ([127, 0, 0, 1], target.port).into(),
                },
                expires: Instant::now() + Duration::from_secs(6),
                offered: None,
                ready: Some(tx),
            },
        );
    }
    let _guard = Ticket(app.clone(), ticket);
    let mut retry = tokio::time::interval(LEASE);
    let deadline = tokio::time::sleep(Duration::from_secs(6));
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            _=&mut deadline=>return Err(offline()),
            _=retry.tick()=>app.config_signals.changed(&target.machine.to_hex()),
            result=&mut rx=>return result.ok().and_then(Result::ok).ok_or_else(offline),
        }
    }
}

async fn bridge(socket: WebSocket, wire: DuplexStream) -> anyhow::Result<()> {
    let (mut send, mut recv) = socket.split();
    let (mut read, mut write) = tokio::io::split(wire);
    let outbound = async {
        let mut buf = [0u8; 16384];
        let mut ping = tokio::time::interval(Duration::from_secs(5));
        loop {
            let message = tokio::select! {
                _=ping.tick()=>Message::Ping(Default::default()),
                n=read.read(&mut buf)=>{let n=n?; if n==0{return anyhow::Ok(())} Message::Binary(buf[..n].to_vec().into())}
            };
            tokio::time::timeout(Duration::from_secs(10), send.send(message)).await??;
        }
    };
    let inbound = async {
        while let Some(frame) = tokio::time::timeout(Duration::from_secs(16), recv.next()).await? {
            match frame? {
                Message::Binary(data) => write.write_all(&data).await?,
                Message::Ping(_) | Message::Pong(_) => {}
                _ => break,
            }
        }
        anyhow::Ok(())
    };
    tokio::select! {result=outbound=>result,result=inbound=>result}
}

impl Broker {
    async fn open(&self, target: Target, host: String) -> ApiResult<DuplexStream> {
        let cell = {
            let mut map = self.pool.0.lock().unwrap();
            map.retain(|_, v| {
                v.get()
                    .map_or(Arc::strong_count(v) > 1, |tx| !tx.is_closed())
            });
            if map.len() >= 256 && !map.contains_key(&target) {
                return Err(offline());
            }
            map.entry(target.clone()).or_default().clone()
        };
        let sender = cell
            .get_or_try_init(|| async {
                let socket = dial(&self.app, &target).await?;
                let (tx, rx) = mpsc::channel(32);
                let (wire, transport) = tokio::io::duplex(131072);
                let app = self.app.clone();
                tokio::spawn(async move {
                    let check = async {
                        loop {
                            tokio::time::sleep(Duration::from_secs(15)).await;
                            if resolve(&app, target.owner, &host, target.port)
                                .await
                                .ok()
                                .as_ref()
                                != Some(&target)
                            {
                                break;
                            }
                        }
                    };
                    tokio::select! {
                        _=bridge(socket,wire)=>{},
                        _=porthub_mesh::forward_transport::internal(transport,rx)=>{},
                        _=check=>{},
                    }
                });
                Ok::<_, ApiError>(tx)
            })
            .await?;
        let (client, stream) = tokio::io::duplex(131072);
        sender.try_send(stream).map_err(|_| offline())?;
        Ok(client)
    }
}

async fn handle(State(broker): State<Broker>, req: HttpRequest) -> ApiResult<Response> {
    let headers = req.headers();
    let field = |key: &'static str| {
        headers
            .get(key)
            .and_then(|h| h.to_str().ok())
            .ok_or_else(denied)
    };
    let owner = ObjectId::parse_str(field("x-provider-owner")?).map_err(|_| denied())?;
    let host = field("x-provider-host")?.to_owned();
    let port = field("x-provider-port")?.parse().map_err(|_| denied())?;
    let target = resolve(&broker.app, owner, &host, port).await?;
    if req.uri().path() == "/resolve" && req.method() == Method::GET {
        return Ok(target.machine.to_hex().into_response());
    }
    if field("x-provider-machine")? != target.machine.to_hex() {
        return Err(denied());
    }
    let path = match (req.method(), req.uri().path()) {
        (&Method::GET, "/v1/models") => "/v1/models",
        (&Method::POST, "/v1/chat/completions") => "/v1/chat/completions",
        _ => return Err(denied()),
    };
    let stream = broker.open(target, host).await?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|_| offline())?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut out = hyper::Request::builder()
        .method(req.method())
        .uri(path)
        .header(header::HOST, format!("127.0.0.1:{port}"))
        .header(header::CONNECTION, "close")
        .header(header::CONTENT_TYPE, "application/json");
    for name in [header::AUTHORIZATION, header::CONTENT_LENGTH] {
        if let Some(value) = req.headers().get(&name) {
            out = out.header(name, value);
        }
    }
    let request = out.body(req.into_body()).map_err(|_| denied())?;
    let response = sender.send_request(request).await.map_err(|_| offline())?;
    let mut reply = Response::builder().status(response.status());
    if let Some(ct) = response.headers().get(header::CONTENT_TYPE) {
        reply = reply.header(header::CONTENT_TYPE, ct);
    }
    reply
        .body(Body::new(response.into_body()))
        .map_err(|_| offline())
}

pub async fn listen(app: Arc<App>) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let path = std::path::Path::new("/run/porthub-inference/providers.sock");
    if !path.parent().is_some_and(|p| p.is_dir()) {
        return std::future::pending().await;
    }
    let (listener, _lease) = porthub_runtime::socket::bind(path).await?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    let router = Router::new().fallback(handle).with_state(Broker {
        app,
        pool: Default::default(),
    });
    axum::serve(listener, router).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn binds_owned_enrollments_only() {
        let o = ObjectId::new();
        let m = ObjectId::new();
        let machine = doc! {"_id":m,"user_id":o,"enabled":true,"name":"worker","aliases":["model"]};
        let peer = doc! {"_id":"p","machine_id":m,"workspace_id":o,"owner_id":o,"ip":"10.1.2.3","enabled":true,"credential_hash":"hash","fingerprint":"fp"};
        let lookup =
            |host, port, row: Document, p: Document| select(o, host, port, "phub", &[row], &[p]);
        for host in ["worker.phub", "model.phub", "10.1.2.3"] {
            assert_eq!(
                lookup(host, 18080, machine.clone(), peer.clone())
                    .unwrap()
                    .machine,
                m
            );
        }
        for host in ["worker", "worker.phub.example", "127.0.0.1", "10.1.2.4"] {
            assert!(lookup(host, 18080, machine.clone(), peer.clone()).is_none());
        }
        assert!(lookup("worker.phub", 22, machine.clone(), peer.clone()).is_none());
        for change in [
            doc! {"enabled":false},
            doc! {"workspace_id":ObjectId::new()},
            doc! {"owner_id":ObjectId::new()},
            doc! {"credential_hash":""},
        ] {
            let mut p = peer.clone();
            p.extend(change);
            assert!(lookup("worker.phub", 18080, machine.clone(), p).is_none());
        }
        for change in [
            doc! {"enabled":false},
            doc! {"private_owner_revoked":true},
            doc! {"user_id":ObjectId::new()},
        ] {
            let mut row = machine.clone();
            row.extend(change);
            assert!(lookup("worker.phub", 18080, row, peer.clone()).is_none());
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires a disposable MongoDB"]
    async fn agent_streams_concurrent_inference_and_revokes_access() -> anyhow::Result<()> {
        use porthub_agent::{control::Control, features::Policy};
        use std::future::IntoFuture;
        use tokio::net::TcpListener;
        use tokio_util::task::AbortOnDropHandle;
        let db = mongodb::Client::with_uri_str(std::env::var("PORTHUB_TEST_MONGO_URI")?)
            .await?
            .database(&format!("inference_peer_{}", Uuid::new_v4().simple()));
        let app = Arc::new(App::new(Default::default(), db.clone()));
        let owner = ObjectId::new();
        let id = ObjectId::new();
        app.collection("users")
            .insert_one(doc! {"_id":owner,"role":"admin"})
            .await?;
        app.collection("machines").insert_one(doc!{"_id":id,"user_id":owner,"name":"worker","enabled":true,"token":"worker-fixture"}).await?;
        app.collection("private_peers").insert_one(doc!{"_id":"test","workspace_id":owner,"owner_id":owner,"machine_id":id,"enabled":true,"credential_hash":"hash","fingerprint":"fp"}).await?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let base = format!("http://{}", listener.local_addr()?);
        let _server = AbortOnDropHandle::new(tokio::spawn(
            axum::serve(listener, router().with_state(app.clone())).into_future(),
        ));
        let control = Arc::new(Control::new(serde_json::from_value(
            serde_json::json!({"server":base,"machine_id":id.to_hex(),"token":"worker-fixture","allow_insecure_http_for_tests":true}),
        )?)?);
        let (_tx, policy) = tokio::sync::watch::channel(Policy::default());
        let worker = app.clone();
        let _offers = AbortOnDropHandle::new(tokio::spawn(async move {
            let mut workers = porthub_agent::forward::Receiver::new();
            let stop = tokio_util::sync::CancellationToken::new();
            loop {
                let mut headers = HeaderMap::new();
                worker.peer_forwards.deliver(&id.to_hex(), &mut headers);
                workers.offer(
                    &porthub_agent::control::Reply {
                        authenticated_tls: false,
                        status: StatusCode::OK,
                        headers,
                        bytes: Vec::new(),
                    },
                    &control,
                    &policy,
                    &stop,
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }));
        let model = TcpListener::bind("127.0.0.1:0").await?;
        let port = model.local_addr()?.port();
        let api = Router::new().route(
            "/v1/chat/completions",
            axum::routing::post(|headers: HeaderMap, body: String| async move {
                assert!(!headers.contains_key("x-provider-owner"));
                assert_eq!(headers[header::AUTHORIZATION], "Bearer fixture");
                body
            }),
        );
        let _worker = AbortOnDropHandle::new(tokio::spawn(axum::serve(model, api).into_future()));
        let broker = Broker {
            app: app.clone(),
            pool: Default::default(),
        };
        let invoke = |machine: ObjectId| {
            handle(
                State(broker.clone()),
                hyper::Request::post("/v1/chat/completions")
                    .header("x-provider-owner", owner.to_hex())
                    .header("x-provider-machine", machine.to_hex())
                    .header("x-provider-host", "worker.phub")
                    .header("x-provider-port", port)
                    .header(header::AUTHORIZATION, "Bearer fixture")
                    .body(Body::from("x".repeat(400000)))
                    .unwrap(),
            )
        };
        assert_eq!(
            invoke(ObjectId::new()).await.err().unwrap().status,
            StatusCode::FORBIDDEN
        );
        let (a, b) = tokio::join!(invoke(id), invoke(id));
        for result in [a, b] {
            let response = result.map_err(|e| anyhow::anyhow!("{}", e.detail))?;
            assert_eq!(response.status(), 200);
            assert_eq!(
                axum::body::to_bytes(response.into_body(), 500000)
                    .await?
                    .len(),
                400000
            );
        }
        assert_eq!(broker.pool.0.lock().unwrap().len(), 1);
        app.collection("private_peers")
            .update_one(doc! {"_id":"test"}, doc! {"$set":{"enabled":false}})
            .await?;
        assert_eq!(
            invoke(id).await.err().unwrap().status,
            StatusCode::FORBIDDEN
        );
        db.drop().await?;
        Ok(())
    }
}
