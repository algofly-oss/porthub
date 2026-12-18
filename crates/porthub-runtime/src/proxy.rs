//! Streaming HTTP/1 proxy with pooled Unix/TCP connections. Upgrade streams
//! retain bytes already read by Hyper and preserve independent half-closes.
use axum::{
    body::Body,
    http::{header, HeaderMap, Request, Response, StatusCode, Uri},
};
use hyper_util::{
    client::legacy::{connect::HttpConnector, Client},
    rt::{TokioExecutor, TokioIo},
};
use hyperlocal::UnixConnector;
use std::{
    path::PathBuf,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ForwardError {
    Transport,
    ResponseTimeout,
}
impl ForwardError {
    pub(crate) fn reason(self) -> &'static str {
        match self {
            Self::Transport => "connection_error",
            Self::ResponseTimeout => "response_timeout",
        }
    }
}

struct Upload {
    inner: Body,
    deadline: Option<Pin<Box<tokio::time::Sleep>>>,
    complete: Option<tokio::sync::oneshot::Sender<()>>,
}
impl hyper::body::Body for Upload {
    type Data = axum::body::Bytes;
    type Error = axum::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        use std::future::Future;
        if self.deadline.as_mut().is_some_and(|timer| timer.as_mut().poll(cx).is_ready()) {
            self.deadline = None;
            self.inner = Body::empty();
            self.complete.take();
            return Poll::Ready(Some(Err(axum::Error::new(std::io::Error::new(
                std::io::ErrorKind::TimedOut, "upload deadline exceeded",
            )))));
        }
        let result = Pin::new(&mut self.inner).poll_frame(cx);
        if matches!(result, Poll::Ready(None)) || self.inner.is_end_stream() {
            if let Some(complete) = self.complete.take() {
                let _ = complete.send(());
            }
        }
        result
    }
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

#[derive(Clone)]
enum Target {
    Unix(PathBuf),
    Network {
        base: Uri,
        pass_host: bool,
        authorization: Option<axum::http::HeaderValue>,
    },
}
#[derive(Clone)]
pub struct HttpProxy {
    target: Target,
    clients: ProxyPool,
    access: Option<Arc<crate::public_access::Gate>>,
    upload_timeout: Option<Duration>,
}
#[derive(Clone)]
pub struct ProxyPool(Arc<Clients>);
struct Clients {
    unix: Client<UnixConnector, Body>,
    network: Client<hyper_rustls::HttpsConnector<HttpConnector>, Body>,
}
impl Default for ProxyPool {
    fn default() -> Self {
        Self::build(None)
    }
}
impl ProxyPool {
    pub fn with_tls_config(config: rustls::ClientConfig) -> Self {
        Self::build(Some(config))
    }
    fn build(config: Option<rustls::ClientConfig>) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let builder = hyper_rustls::HttpsConnectorBuilder::new();
        let tls = match config {
            Some(mut config) => {
                config.alpn_protocols.clear();
                builder.with_tls_config(config)
            }
            None => builder.with_webpki_roots(),
        };
        let mut connector = HttpConnector::new();
        connector.enforce_http(false);
        connector.set_connect_timeout(Some(Duration::from_secs(3)));
        connector.set_nodelay(true);
        let https = tls.https_or_http().enable_http1().wrap_connector(connector);
        Self(Arc::new(Clients {
            unix: Client::builder(TokioExecutor::new())
                .pool_max_idle_per_host(16)
                .pool_idle_timeout(Duration::from_secs(60))
                .build(UnixConnector),
            network: Client::builder(TokioExecutor::new())
                .pool_max_idle_per_host(16)
                .pool_idle_timeout(Duration::from_secs(60))
                .build(https),
        }))
    }
}
impl HttpProxy {
    pub fn unix(path: PathBuf) -> Self {
        Self {
            target: Target::Unix(path),
            clients: ProxyPool::default(),
            upload_timeout: None,
            access: None,
        }
    }
    pub fn tcp(base: &str) -> anyhow::Result<Self> {
        let uri: Uri = base.parse()?;
        anyhow::ensure!(
            uri.scheme_str() == Some("http")
                && uri.authority().is_some()
                && uri.path() == "/"
                && uri.query().is_none(),
            "internal TCP proxy requires an HTTP origin without a path"
        );
        let mut proxy = Self::web(base, true, ProxyPool::default())?;
        proxy.upload_timeout = None;
        Ok(proxy)
    }
    pub fn web(base: &str, pass_host: bool, clients: ProxyPool) -> anyhow::Result<Self> {
        use base64::Engine;
        let mut url = url::Url::parse(base)?;
        anyhow::ensure!(
            matches!(url.scheme(), "http" | "https") && url.host_str().is_some(),
            "web upstream must use HTTP or HTTPS"
        );
        url.set_fragment(None);
        let authorization = if !url.username().is_empty() || url.password().is_some() {
            let username = percent_encoding::percent_decode_str(url.username()).decode_utf8()?;
            let password =
                percent_encoding::percent_decode_str(url.password().unwrap_or("")).decode_utf8()?;
            Some(
                format!(
                    "Basic {}",
                    base64::engine::general_purpose::STANDARD
                        .encode(format!("{username}:{password}"))
                )
                .parse()?,
            )
        } else {
            None
        };
        url.set_username("")
            .map_err(|_| anyhow::anyhow!("invalid upstream credentials"))?;
        url.set_password(None)
            .map_err(|_| anyhow::anyhow!("invalid upstream credentials"))?;
        Ok(Self {
            target: Target::Network {
                base: url.as_str().parse()?,
                pass_host,
                authorization,
            },
            clients,
            upload_timeout: Some(Duration::from_secs(30 * 60)),
            access: None,
        })
    }

    pub fn with_access(
        mut self,
        id: &str,
        config: Option<crate::public_access::Config>,
    ) -> anyhow::Result<Self> {
        self.access = config
            .map(|config| crate::public_access::Gate::new(id, config).map(Arc::new))
            .transpose()?;
        Ok(self)
    }

    pub async fn forward(&self, request: Request<Body>) -> Response<Body> {
        self.forward_with_security(request, false).await
    }

    pub async fn forward_with_security(
        &self,
        request: Request<Body>,
        secure: bool,
    ) -> Response<Body> {
        let request = if let Some(gate) = &self.access {
            match gate.authorize(request, secure).await {
                Ok(request) => request,
                Err(response) => return response,
            }
        } else {
            request
        };
        self.try_forward(request, Duration::from_secs(310), None)
            .await
            .unwrap_or_else(|_| failure())
    }

    /// Return transport errors separately from real upstream HTTP responses.
    /// The optional lease follows an upgraded connection until it closes.
    pub(crate) async fn try_forward(
        &self,
        mut request: Request<Body>,
        response_timeout: Duration,
        lease: Option<Arc<dyn Send + Sync>>,
    ) -> Result<Response<Body>, ForwardError> {
        let start = tokio::time::Instant::now();
        let upgrade = is_upgrade(request.headers());
        let downstream = upgrade.then(|| hyper::upgrade::on(&mut request));
        let path = request
            .uri()
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("/");
        let uri = match &self.target {
            Target::Unix(socket) => hyperlocal::Uri::new(socket, path).into(),
            Target::Network { base, .. } => {
                let incoming = request.uri().path();
                let root = base.path();
                let joined = match (root.ends_with('/'), incoming.starts_with('/')) {
                    (true, true) => format!("{}{}", root, &incoming[1..]),
                    (false, false) => format!("{root}/{incoming}"),
                    _ => format!("{root}{incoming}"),
                };
                let query = [base.query(), request.uri().query()]
                    .into_iter()
                    .flatten()
                    .filter(|q| !q.is_empty())
                    .collect::<Vec<_>>()
                    .join("&");
                let target = format!(
                    "{}://{}{}{}{}",
                    base.scheme_str().unwrap(),
                    base.authority().unwrap(),
                    joined,
                    if query.is_empty() { "" } else { "?" },
                    query
                );
                match target.parse() {
                    Ok(uri) => uri,
                    Err(_) => return Err(ForwardError::Transport),
                }
            }
        };
        *request.uri_mut() = uri;
        // The ingress may negotiate HTTP/2 (for example with Cloudflare),
        // while both upstream pools deliberately speak HTTP/1.1.
        *request.version_mut() = axum::http::Version::HTTP_11;
        let protocol = upgrade
            .then(|| request.headers().get(header::UPGRADE).cloned())
            .flatten();
        strip_hop_headers(request.headers_mut());
        if let Some(ip) = request.extensions().get::<crate::web_activity::ClientIp>().copied() {
            ip.write(request.headers_mut());
        }
        if let Some(protocol) = protocol {
            request.headers_mut().insert(
                header::CONNECTION,
                axum::http::HeaderValue::from_static("Upgrade"),
            );
            request.headers_mut().insert(header::UPGRADE, protocol);
        }
        if let Target::Network {
            base,
            pass_host,
            authorization,
        } = &self.target
        {
            if !pass_host {
                let Ok(host) = base.authority().unwrap().as_str().parse() else {
                    return Err(ForwardError::Transport);
                };
                request.headers_mut().insert(header::HOST, host);
            }
            if let Some(authorization) = authorization {
                request
                    .headers_mut()
                    .insert(header::AUTHORIZATION, authorization.clone());
            }
        }
        let (complete, uploaded) = tokio::sync::oneshot::channel();
        let (parts, body) = request.into_parts();
        use hyper::body::Body as _;
        let complete = if body.is_end_stream() {
            let _ = complete.send(());
            None
        } else {
            Some(complete)
        };
        let request = Request::from_parts(
            parts,
            Body::new(Upload {
                inner: body,
                deadline: self.upload_timeout.filter(|_| complete.is_some())
                    .map(|limit| Box::pin(tokio::time::sleep_until(start + limit))),
                complete,
            }),
        );
        let forwarding = async {
            match &self.target {
                Target::Unix(_) => self.clients.0.unix.request(request).await,
                Target::Network { .. } => self.clients.0.network.request(request).await,
            }
        };
        tokio::pin!(forwarding);
        // Limit the complete wait for upstream headers, including a stalled
        // client upload. Response bodies and upgraded streams have no such cap.
        let headers = async {
            tokio::select! {
                result = &mut forwarding => Ok(result),
                _ = uploaded => tokio::time::timeout(response_timeout, &mut forwarding).await,
            }
        };
        let result = match self.upload_timeout {
            Some(limit) => tokio::time::timeout_at(start + limit.max(response_timeout), headers)
                .await.map_err(|_| ForwardError::ResponseTimeout)?,
            None => headers.await,
        };
        let mut response = result
            .map_err(|_| ForwardError::ResponseTimeout)?
            .map_err(|_| if self.upload_timeout.is_some_and(|limit| start.elapsed() >= limit) {
                ForwardError::ResponseTimeout
            } else { ForwardError::Transport })?;
        if response.status() == StatusCode::SWITCHING_PROTOCOLS {
            let Some(downstream) = downstream else {
                return Err(ForwardError::Transport);
            };
            let upstream = hyper::upgrade::on(&mut response);
            tokio::spawn(async move {
                let _lease = lease;
                let upgraded = tokio::time::timeout(Duration::from_secs(10), async {
                    tokio::try_join!(downstream, upstream)
                })
                .await;
                if let Ok(Ok((a, b))) = upgraded {
                    let _ = porthub_io::copy_bidirectional(
                        &mut TokioIo::new(a),
                        &mut TokioIo::new(b),
                        porthub_io::half_close_idle_timeout(),
                    )
                    .await;
                }
            });
        } else {
            strip_hop_headers(response.headers_mut());
        }
        let (parts, body) = response.into_parts();
        Ok(Response::from_parts(parts, Body::new(body)))
    }
}
fn is_upgrade(headers: &HeaderMap) -> bool {
    headers.contains_key(header::UPGRADE)
        && headers
            .get_all(header::CONNECTION)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|v| {
                v.split(',')
                    .any(|t| t.trim().eq_ignore_ascii_case("upgrade"))
            })
}
fn strip_hop_headers(headers: &mut HeaderMap) {
    let named: Vec<String> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(',').map(|t| t.trim().to_owned()))
        .collect();
    for name in named {
        headers.remove(name);
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
}
fn failure() -> Response<Body> {
    Response::builder()
        .status(StatusCode::BAD_GATEWAY)
        .body(Body::from("Upstream unavailable"))
        .unwrap()
}

#[cfg(test)]
mod deadline_tests {
    use super::*;

    #[tokio::test]
    async fn virtual_host_stops_waiting_for_an_unfinished_upload() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let app = axum::Router::new().route("/", axum::routing::post(|_: axum::body::Bytes| async {}));
            axum::serve(listener, app).await.unwrap();
        });
        let mut proxy = HttpProxy::web(&format!("http://{address}"), true, ProxyPool::default()).unwrap();
        proxy.upload_timeout = Some(Duration::from_millis(150));
        let stream = futures_util::stream::pending::<Result<axum::body::Bytes, std::io::Error>>();
        let request = Request::post("/").body(Body::from_stream(stream)).unwrap();
        let result = tokio::time::timeout(Duration::from_secs(3),
            proxy.try_forward(request, Duration::from_millis(100), None)).await.unwrap();
        assert!(matches!(result, Err(ForwardError::ResponseTimeout)));
        server.abort();
    }
}
