mod admin;
mod config;
mod inference;
mod migration;
mod peer;
mod scheduler;
mod store;

use std::{
    collections::{HashMap, HashSet, VecDeque},
    fs,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    os::unix::fs::{FileTypeExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::ensure;
use axum::{
    extract::{DefaultBodyLimit, Request},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{any, post},
    Json, Router,
};
use config::{Private, Provider};
use reqwest::{
    dns::{Addrs, Name, Resolve, Resolving},
    Client,
};
use serde_json::json;
use store::{stamp, Store, Usage};
use tokio::{
    net::{TcpListener, UnixListener, UnixStream},
    process::Command,
    signal,
    task::JoinSet,
};

type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
struct Error(StatusCode, String);

impl Error {
    fn bad(message: impl Into<String>) -> Self {
        Self(StatusCode::BAD_REQUEST, message.into())
    }
    fn missing() -> Self {
        Self(StatusCode::NOT_FOUND, "Resource unavailable".into())
    }
    fn upstream(message: impl Into<String>) -> Self {
        Self(StatusCode::BAD_GATEWAY, message.into())
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        (
            self.0,
            Json(json!({"error":{"message":self.1,"type":"gateway_error"}})),
        )
            .into_response()
    }
}

impl From<anyhow::Error> for Error {
    fn from(error: anyhow::Error) -> Self {
        tracing::warn!(kind = %error.root_cause(), "Inference service operation failed");
        Self(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Inference service operation failed".into(),
        )
    }
}
impl From<mongodb::error::Error> for Error {
    fn from(error: mongodb::error::Error) -> Self {
        anyhow::Error::from(error).into()
    }
}
impl From<serde_json::Error> for Error {
    fn from(error: serde_json::Error) -> Self {
        anyhow::Error::from(error).into()
    }
}

const MAX_BODY: usize = 32 * 1024 * 1024;

struct App {
    store: Arc<Store>,
    seed: tokio::sync::Mutex<()>,
    interrupted_usage: tokio::sync::mpsc::Sender<Usage>,
    runtime: Mutex<Runtime>,
    private: Private,
    owners: HashSet<String>,
    deep_url: Option<String>,
    private_base: String,
    cloud: Client,
    local: Client,
    workers: HashMap<String, Client>,
}

#[derive(Default)]
struct Runtime {
    scheduler: scheduler::Scheduler,
    active: HashMap<String, usize>,
    recent: HashMap<String, VecDeque<tokio::time::Instant>>,
    traffic: HashMap<String, VecDeque<Traffic>>,
    health: HashMap<(String, String), u16>,
}

#[derive(serde::Serialize)]
struct Traffic {
    stamp: i64,
    in_bytes: usize,
    out_bytes: usize,
}

#[derive(Clone)]
struct Site {
    app: Arc<App>,
    namespace: &'static str,
    origin: Option<String>,
    control: bool,
    started: i64,
}

impl App {
    async fn new(
        db: &mongodb::Database,
        state: &Path,
        private: Private,
        owners: HashSet<String>,
        deep_url: Option<String>,
        private_base: String,
    ) -> anyhow::Result<Self> {
        let client = || {
            Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(Duration::from_secs(8))
                .read_timeout(Duration::from_secs(1200))
        };
        let workers = private
            .sockets
            .iter()
            .map(|(url, socket)| {
                ensure!(
                    private.fixed.contains_key(url) && socket.is_absolute(),
                    "Worker socket requires a registered endpoint and absolute socket path"
                );
                Ok((url.clone(), client().unix_socket(socket.as_path()).build()?))
            })
            .collect::<anyhow::Result<HashMap<_, _>>>()?;
        let store = Arc::new(Store::open(db, state).await?);
        let (interrupted_usage, mut queue) = tokio::sync::mpsc::channel(256);
        let writer = store.clone();
        tokio::spawn(async move {
            while let Some(record) = queue.recv().await {
                if let Err(error) = writer.record_usage(record).await {
                    tracing::warn!(?error, "Could not record interrupted inference request");
                }
            }
        });
        Ok(Self {
            store,
            seed: tokio::sync::Mutex::default(),
            interrupted_usage,
            runtime: Mutex::default(),
            private,
            owners,
            deep_url,
            private_base,
            workers,
            local: client().build()?,
            cloud: client()
                .https_only(true)
                .dns_resolver(Arc::new(PublicDns))
                .build()?,
        })
    }

    async fn upstream(
        &self,
        gid: &str,
        p: &Provider,
        method: reqwest::Method,
        path: &str,
    ) -> Result<reqwest::RequestBuilder> {
        let gateway = self.store.gateway(gid, None).await?;
        let mut key = self.store.secret(&gateway, "providers", &p.id)?;
        if !gateway.config.providers.iter().any(|curr| {
            curr.id == p.id
                && curr.url == p.url
                && curr.peer_machine == p.peer_machine
                && curr.local == p.local
        }) {
            return Err(Error::upstream("Provider changed"));
        }
        let send = |request: reqwest::RequestBuilder, key: Option<String>| match key {
            Some(k) => request.bearer_auth(k),
            None => request,
        };
        if p.local {
            let registered = self.owners.contains(&gateway.owner) && self.private.allows(&p.url);
            if !registered && p.peer_machine.is_none() {
                return Err(Error::upstream("Private endpoint registration removed"));
            }
            if registered && key.is_none() {
                if let Some(path) = self.private.credential_file(&p.url) {
                    key = Some(
                        tokio::fs::read_to_string(path)
                            .await
                            .map_err(|_| Error::upstream("Worker credential is unavailable"))?
                            .trim()
                            .into(),
                    );
                }
            }
            if let Some(machine) = &p.peer_machine {
                let url =
                    url::Url::parse(&p.url).map_err(|_| Error::upstream("Invalid provider URL"))?;
                let request = peer::request(&gateway.owner, &url, method, &format!("/v1/{path}"))?
                    .header("x-provider-machine", machine);
                return Ok(send(request, key));
            }
            let client = self.workers.get(&p.url).unwrap_or(&self.local);
            return Ok(send(
                client.request(method, format!("{}/{path}", p.url)),
                key,
            ));
        }
        let url = url::Url::parse(&p.url).map_err(|_| Error::upstream("Invalid provider URL"))?;
        if url.scheme() != "https"
            || match url.host() {
                Some(url::Host::Ipv4(ip)) => !public_ip(ip.into()),
                Some(url::Host::Ipv6(ip)) => !public_ip(ip.into()),
                Some(url::Host::Domain(_)) => false,
                None => true,
            }
        {
            return Err(Error::upstream("Cloud provider address is not public"));
        }
        Ok(send(
            self.cloud.request(method, format!("{}/{path}", p.url)),
            key,
        ))
    }

    fn traffic(&self, gid: &str, incoming: usize, outgoing: usize) {
        let mut runtime = self.runtime.lock().unwrap();
        let buckets = runtime.traffic.entry(gid.into()).or_default();
        let now = stamp();
        if buckets.back().is_none_or(|bucket| bucket.stamp != now) {
            if buckets.len() == 31 {
                buckets.pop_front();
            }
            buckets.push_back(Traffic {
                stamp: now,
                in_bytes: 0,
                out_bytes: 0,
            });
        }
        let bucket = buckets.back_mut().unwrap();
        bucket.in_bytes += incoming;
        bucket.out_bytes += outgoing;
    }
}

impl Site {
    fn owner(&self, headers: &HeaderMap) -> Result<String> {
        let owner = headers
            .get("x-inference-owner")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        if !self.control
            || owner.len() != 24
            || !owner
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(Error(
                StatusCode::FORBIDDEN,
                "Administrator required".into(),
            ));
        }
        if self.namespace.is_empty() {
            return Ok(owner.into());
        }
        Ok(format!("{}:{owner}", self.namespace))
    }

    fn router(self) -> Router {
        let router = if self.control {
            Router::new()
                .route("/manage/{*path}", any(admin::manage))
                .route("/disclose/{gid}/{kind}/{id}", post(admin::disclose))
                .route("/{ingress}/{gid}/v1/{*operation}", any(inference::invoke))
        } else {
            Router::new().route("/{ingress}/{gid}/v1/{*operation}", any(inference::invoke))
        };
        router
            .layer(DefaultBodyLimit::max(MAX_BODY))
            .layer(middleware::from_fn(no_cache))
            .with_state(self)
    }
}

async fn no_cache(req: Request, next: Next) -> Response {
    let mut response = next.run(req).await;
    response
        .headers_mut()
        .entry(header::CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-store"));
    response
}

struct PublicDns;

impl Resolve for PublicDns {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let addresses: Vec<SocketAddr> =
                tokio::net::lookup_host((name.as_str(), 0)).await?.collect();
            if addresses.is_empty() || !addresses.iter().all(|address| public_ip(address.ip())) {
                return Err(std::io::Error::other(
                    "Cloud endpoint resolved to a non-public address",
                )
                .into());
            }
            Ok(Box::new(addresses.into_iter()) as Addrs)
        })
    }
}

fn public_ip(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => public_v4(ip),
        IpAddr::V6(ip) => {
            let [first, second, ..] = ip.segments();
            (0x2000..0x4000).contains(&first)
                && first != 0x2002
                && first != 0x3fff
                && !(first == 0x2001 && (second < 0x200 || second == 0xdb8))
        }
    }
}

fn public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !ip.is_private()
        && !ip.is_link_local()
        && !ip.is_loopback()
        && !ip.is_documentation()
        && a != 0
        && a < 224
        && !matches!((a, b), (100, 64..=127) | (198, 18..=19))
        && !matches!((a, b, c), (192, 0, 0) | (192, 88, 99))
}

async fn bind_socket(path: &Path, acl: Option<&str>) -> anyhow::Result<UnixListener> {
    if let Ok(metadata) = fs::symlink_metadata(path) {
        ensure!(
            metadata.file_type().is_socket(),
            "Inference socket path is occupied"
        );
        match UnixStream::connect(path).await {
            Ok(_) => anyhow::bail!("Inference socket is already listening"),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
                ) => {}
            Err(error) => return Err(error.into()),
        }
        fs::remove_file(path)?;
    }
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    if let Some(uid) = acl {
        ensure!(
            !uid.is_empty() && uid.bytes().all(|byte| byte.is_ascii_digit()),
            "Invalid inference socket ACL UID"
        );
        ensure!(
            Command::new("setfacl")
                .args(["-m", &format!("u:{uid}:rw")])
                .arg(path)
                .status()
                .await?
                .success(),
            "Cannot grant PortHub access to inference socket"
        );
    }
    Ok(listener)
}

fn optional(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    if let Some(arg) = std::env::args().nth(1) {
        match arg.as_str() {
            "--help" | "-h" => println!("PortHub OpenAI-compatible inference executor\n\nUsage: porthub-inference\n\nConfiguration uses PH_* environment variables."),
            "--version" | "-V" => println!("porthub-inference {}", env!("CARGO_PKG_VERSION")),
            _ => anyhow::bail!("Unknown inference executor argument"),
        }
        return Ok(());
    }
    tracing_subscriber::fmt().with_target(false).init();
    let private = Private {
        fixed: serde_json::from_str(
            &optional("PH_PRIVATE_ENDPOINTS").unwrap_or_else(|| "{}".into()),
        )?,
        sockets: serde_json::from_str(
            &optional("PH_WORKER_SOCKETS").unwrap_or_else(|| "{}".into()),
        )?,
        cidrs: optional("PH_PRIVATE_CIDRS")
            .into_iter()
            .flat_map(|entry| entry.split(',').map(str::to_owned).collect::<Vec<_>>())
            .filter(|entry| !entry.is_empty())
            .map(|entry| entry.parse())
            .collect::<std::result::Result<_, _>>()?,
    };
    let owners = optional("PH_DEEP_OWNERS").map_or_else(HashSet::new, |owners| {
        owners.split(',').map(str::to_owned).collect()
    });
    let uri = optional("MONGO_DATABASE_URI")
        .ok_or_else(|| anyhow::anyhow!("MONGO_DATABASE_URI required"))?;
    let mut options = mongodb::options::ClientOptions::parse(&uri)
        .await
        .map_err(|_| anyhow::anyhow!("Invalid MongoDB connection configuration"))?;
    options.app_name = Some("porthub-inference".into());
    options.server_selection_timeout = Some(Duration::from_secs(10));
    let client = mongodb::Client::with_options(options)?;
    let db = optional("MONGO_DATABASE_NAME")
        .map(|name| client.database(&name))
        .or_else(|| client.default_database())
        .ok_or_else(|| anyhow::anyhow!("MongoDB database name required"))?;
    let site = Site {
        app: Arc::new(
            App::new(
                &db,
                Path::new(
                    &optional("PH_INFERENCE_STATE").unwrap_or_else(|| "/data/inference".into()),
                ),
                private,
                owners,
                optional("PH_DEEP_URL"),
                optional("PH_PRIVATE_BASE")
                    .unwrap_or_else(|| "http://127.0.0.1:18085".into())
                    .trim_end_matches('/')
                    .into(),
            )
            .await?,
        ),
        namespace: "",
        control: true,
        origin: optional("PH_PUBLIC_ORIGIN"),
        started: stamp(),
    };
    let primary = PathBuf::from(
        optional("PH_INFERENCE_SOCKET")
            .unwrap_or_else(|| "/run/porthub-inference/executor.sock".into()),
    );
    let peer = optional("PH_PEER_SOCKET").map(PathBuf::from);
    let primary_listener = bind_socket(&primary, optional("PH_SOCKET_ACL_UID").as_deref()).await?;
    let peer_listener = if let Some(path) = &peer {
        Some(bind_socket(path, optional("PH_PEER_SOCKET_ACL_UID").as_deref()).await?)
    } else {
        None
    };
    let private_listener = if let Some(address) = optional("PH_PRIVATE_BIND") {
        let port = optional("PH_PRIVATE_PORT").map_or(Ok(18085), |port| port.parse())?;
        Some(TcpListener::bind((address.as_str(), port)).await?)
    } else {
        None
    };

    let (shutdown, rx) = tokio::sync::watch::channel(false);
    let wait = || {
        let mut rx = rx.clone();
        async move {
            let _ = rx.wait_for(|stopped| *stopped).await;
        }
    };
    let mut tasks = JoinSet::new();
    let primary_router = site.clone().router();
    let stop = wait();
    tasks.spawn(async move {
        axum::serve(primary_listener, primary_router)
            .with_graceful_shutdown(stop)
            .await
    });
    if let Some(peer_listener) = peer_listener {
        let peer_router = Site {
            namespace: "peer",
            origin: optional("PH_PEER_PUBLIC_ORIGIN"),
            ..site.clone()
        }
        .router();
        let stop = wait();
        tasks.spawn(async move {
            axum::serve(peer_listener, peer_router)
                .with_graceful_shutdown(stop)
                .await
        });
    }
    if let Some(private_listener) = private_listener {
        let private_router = Site {
            control: false,
            ..site.clone()
        }
        .router();
        let stop = wait();
        tasks.spawn(async move {
            axum::serve(private_listener, private_router)
                .with_graceful_shutdown(stop)
                .await
        });
    }
    let mut terminate = signal::unix::signal(signal::unix::SignalKind::terminate())?;
    let failure = tokio::select! {
        result = tasks.join_next() => Some(result),
        _ = signal::ctrl_c() => None,
        _ = terminate.recv() => None,
    };
    let _ = shutdown.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(20), tasks.join_all()).await;
    let _ = fs::remove_file(primary);
    if let Some(path) = peer {
        let _ = fs::remove_file(path);
    }
    if let Some(result) = failure {
        if let Some(result) = result {
            result??;
        }
        anyhow::bail!("Inference listener stopped unexpectedly");
    }
    Ok(())
}

#[cfg(test)]
mod tests;
