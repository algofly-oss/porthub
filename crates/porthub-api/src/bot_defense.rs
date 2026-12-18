//! Anonymous portal traffic shares a budget across paths. Client hints only
//! change its cost. The application still authorizes each operation normally.
use crate::{
    auth,
    auth_limits::{client, retry},
    domain::machine_client,
    error::ApiResult,
    App,
};
use axum::{
    body::{to_bytes, Body},
    extract::{Request, State},
    http::{HeaderMap, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use std::{
    collections::{hash_map::RandomState, HashMap},
    hash::BuildHasher,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

#[derive(Default)]
pub(crate) struct Defense {
    keys: RandomState,
    state: Mutex<StateMap>,
}
#[derive(Default)]
struct StateMap {
    rows: HashMap<IpAddr, Visitor>,
    sweep: Option<Instant>,
}
struct Visitor {
    until: Instant,
    misses: HashMap<u64, Instant>,
    ban: Option<Instant>,
}
const WINDOW: Duration = Duration::from_secs(120);
const BAN: Duration = Duration::from_secs(900);
const STEP: Duration = Duration::from_millis(500);
fn cost(h: &HeaderMap) -> u32 {
    let browser = h
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.contains("Mozilla/"));
    if browser
        && ["sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest"]
            .iter()
            .any(|&k| !h.contains_key(k))
    {
        3
    } else {
        1
    }
}

// Loading two cold PairDrop clients behind one NAT fetches more than 120
// assets. Meter static GETs at a lower cost while retaining the shared ban,
// miss tracking and full charge for API requests and signaling.
fn charge(req: &Request) -> Duration {
    let path = req.uri().path();
    let asset = req.method() == axum::http::Method::GET
        && (path.starts_with("/_next/static/")
            || path.starts_with("/pairdrop/scripts/")
            || path.starts_with("/pairdrop/styles/")
            || path.starts_with("/pairdrop/images/")
            || path.starts_with("/pairdrop/lang/"));
    let amount = STEP * cost(req.headers());
    if asset { amount / 16 } else { amount }
}

impl Defense {
    fn admit(&self, ip: IpAddr, cost: Duration, now: Instant) -> ApiResult<()> {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if s.sweep.is_none_or(|t| t <= now) {
            s.rows.retain(|_, v| {
                v.ban.is_some_and(|t| t > now)
                    || v.until > now
                    || v.misses.values().any(|&t| now - t < WINDOW)
            });
            s.sweep = Some(now + Duration::from_secs(15));
        }
        if s.rows.len() >= 32_768 && !s.rows.contains_key(&ip) {
            return Err(retry(Duration::from_secs(15)));
        }
        let v = s.rows.entry(ip).or_insert_with(|| Visitor {
            until: now,
            misses: HashMap::new(),
            ban: None,
        });
        if let Some(t) = v.ban.filter(|&t| t > now) {
            return Err(retry(t - now));
        }
        let next = v.until.max(now) + cost;
        if next > now + STEP * 120 {
            return Err(retry(next - (now + STEP * 120)));
        }
        v.until = next;
        Ok(())
    }
    fn miss(&self, ip: IpAddr, path: u64, now: Instant) {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(v) = s.rows.get_mut(&ip) {
            if v.ban.is_some_and(|t| t > now) {
                return;
            }
            v.misses.retain(|_, t| now - *t < WINDOW);
            v.misses.insert(path, now);
            if v.misses.len() > 20 {
                v.ban = Some(now + BAN);
                v.misses.clear();
                tracing::warn!(client_ip = %ip, block_seconds = BAN.as_secs(), "temporarily limiting anonymous requests after repeated missing routes");
            }
        }
    }
}

#[derive(Default, Deserialize)]
struct Credentials {
    #[serde(default)]
    machine_id: String,
    #[serde(default)]
    peer_id: String,
    #[serde(default)]
    token: String,
}

async fn known(app: &App, req: &mut Request) -> ApiResult<bool> {
    if app.file_relay.is_sender(req) {
        return Ok(true);
    }
    let cookie = auth::token(req.headers(), app);
    if auth::user_id(app, &cookie).await?.is_some() {
        return Ok(true);
    }
    let id = req
        .headers()
        .get("x-porthub-machine-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let token = req
        .headers()
        .get("x-porthub-machine-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let path_owned = req.uri().path().to_owned();
    let path = path_owned.as_str();
    let creds = if path == "/api/private/client/log-stream" && !token.is_empty() && req.headers().contains_key("x-porthub-peer-id") {
        Credentials { peer_id: req.headers().get("x-porthub-peer-id").and_then(|v| v.to_str().ok()).unwrap_or("").to_owned(),
            token, ..Default::default() }
    } else if !id.is_empty() && !token.is_empty() {
        Credentials {
            machine_id: id,
            token,
            ..Default::default()
        }
    } else if let Some((id, tail)) = path
        .strip_prefix("/api/machines/")
        .and_then(|p| p.split_once('/'))
        .filter(|(id, _)| mongodb::bson::oid::ObjectId::parse_str(id).is_ok())
    {
        Credentials {
            machine_id: id.into(),
            token: tail.split('/').next().unwrap_or("").into(),
            ..Default::default()
        }
    } else if matches!(
        path,
        "/api/machines/client/auth"
            | "/api/machines/client/sync"
            | "/api/machines/client/identity"
            | "/api/machines/client/private-install"
            | "/api/machines/client/deletion-ack"
            | "/api/machines/client/config"
            | "/api/machines/client/config.toml"
            | "/api/machines/client/changes"
            | "/api/machines/client/changes.toml"
            | "/api/machines/client/log-stream"
            | "/api/machines/client/logs"
            | "/api/private/client/log-stream"
            | "/api/private/client/logs"
    ) || matches!(
        path,
        "/api/machines/sync" | "/api/access/private/sync" | "/api/access/private/changes"
    ) {
        if req.method() == axum::http::Method::POST {
            // These routes already consume bounded JSON, never streamed uploads.
            let body = to_bytes(std::mem::take(req.body_mut()), 4 * 1024 * 1024)
                .await
                .map_err(|_| {
                    crate::error::ApiError::new(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "Request body is too large",
                    )
                })?;
            let creds = serde_json::from_slice(&body).unwrap_or_default();
            *req.body_mut() = Body::from(body);
            creds
        } else {
            {
                let mut c = Credentials::default();
                for (key, value) in
                    url::form_urlencoded::parse(req.uri().query().unwrap_or("").as_bytes())
                {
                    match key.as_ref() {
                        "token" => c.token = value.into_owned(),
                        "peer_id" => c.peer_id = value.into_owned(),
                        "machine_id" => c.machine_id = value.into_owned(),
                        _ => {}
                    }
                }
                c
            }
        }
    } else {
        return Ok(false);
    };
    if creds.token.is_empty() || creds.token.len() > 512 {
        return Ok(false);
    }
    if mongodb::bson::oid::ObjectId::parse_str(&creds.machine_id).is_ok() {
        return match machine_client::authenticate(app, &creds.machine_id, &creds.token).await {
            Ok(_) => Ok(true),
            Err(e) if e.status.is_server_error() => Err(e),
            Err(_) => Ok(false),
        };
    }
    if !creds.peer_id.is_empty() && creds.peer_id.len() <= 60 {
        use mongodb::bson::doc;
        return Ok(app
            .collection("private_peers")
            .find_one(doc! {"_id":creds.peer_id,"enabled":true,
            "credential_hash":crate::domain::workspaces::token_digest(&creds.token)})
            .projection(doc! {"_id":1})
            .await?
            .is_some());
    }
    Ok(false)
}

pub(crate) async fn protect(State(app): State<Arc<App>>, mut req: Request, next: Next) -> Response {
    // Session probes are high-frequency UI polling, including during startup.
    if req.method() == axum::http::Method::GET
        && matches!(req.uri().path(), "/api/auth/me" | "/api/auth/settings")
    {
        return next.run(req).await;
    }
    match known(&app, &mut req).await {
        Ok(true) => return next.run(req).await,
        Err(error) => return error.into_response(),
        Ok(false) => {}
    }
    let ip = client(req.headers());
    if let Err(e) = app
        .bot_defense
        .admit(ip, charge(&req), Instant::now())
    {
        return e.into_response();
    }
    let path = app.bot_defense.keys.hash_one(req.uri().path());
    let response = next.run(req).await;
    if matches!(
        response.status(),
        StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
    ) {
        app.bot_defense.miss(ip, path, Instant::now());
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_static_gets_receive_the_asset_rate() {
        for (method, path, expected) in [
            ("GET", "/_next/static/chunks/page.js", STEP / 16),
            ("GET", "/pairdrop/scripts/ui.js", STEP / 16),
            ("GET", "/pairdrop/server", STEP),
            ("POST", "/pairdrop/scripts/ui.js", STEP),
            ("GET", "/api/transfers/next", STEP),
        ] {
            let req = Request::builder().method(method).uri(path).body(Body::empty()).unwrap();
            assert_eq!(charge(&req), expected);
        }
    }

    #[test]
    fn anonymous_limits_and_scanner_ban_expire() {
        let ip = "192.0.2.1".parse().unwrap();
        let now = Instant::now();
        let guard = Defense::default();
        for _ in 0..40 {
            assert!(guard.admit(ip, STEP * 3, now).is_ok());
        }
        assert!(guard.admit(ip, STEP, now).is_err());
        assert!(guard.admit(ip, STEP, now + STEP).is_ok());
        for _ in 0..24 {
            guard.miss(ip, 0, now);
        }
        for p in 1..20 {
            guard.miss(ip, p, now);
        }
        assert!(guard.admit(ip, STEP, now + Duration::from_secs(2)).is_ok());
        guard.miss(ip, 20, now + Duration::from_secs(2));
        assert!(guard.admit(ip, STEP, now + WINDOW).is_err());
        assert!(guard.admit(ip, STEP, now + BAN + WINDOW).is_ok());
    }
}

#[cfg(test)]
mod integration_tests {
    use super::*;
    use axum::{routing::get, Router};
    use mongodb::bson::{doc, oid::ObjectId};
    use tower::ServiceExt;

    #[tokio::test]
    #[ignore = "requires isolated MongoDB via PORTHUB_TEST_MONGO_URI"]
    async fn a_shared_address_block_applies_only_to_anonymous_requests() -> anyhow::Result<()> {
        let mongo = mongodb::Client::with_uri_str(std::env::var("PORTHUB_TEST_MONGO_URI")?).await?;
        let db = mongo.database(&format!("porthub_test_{}", ObjectId::new().to_hex()));
        let app = Arc::new(App::new(Default::default(), db.clone()));
        let result = async {
            let now = Instant::now();
            let ip = "192.0.2.17".parse()?;
            assert!(app.bot_defense.admit(ip, STEP, now).is_ok());
            for path in 0..21 { app.bot_defense.miss(ip, path, now); }
            let id = ObjectId::new();
            db.collection("users").insert_one(doc!{"_id":id}).await?;
            db.collection("user_sessions").insert_one(doc!{"_id":"test-session","user_id":id.to_hex()}).await?;
            db.collection("machines").insert_one(doc!{"_id":id,"token":"test-machine"}).await?;
            let router = Router::new().route("/", get(|| async { StatusCode::NO_CONTENT }))
                .layer(axum::middleware::from_fn_with_state(app.clone(), protect));
            for (cookie, token, status) in [
                ("", "", StatusCode::TOO_MANY_REQUESTS),
                ("wrong", "wrong", StatusCode::TOO_MANY_REQUESTS),
                ("test-session", "", StatusCode::NO_CONTENT),
                ("", "test-machine", StatusCode::NO_CONTENT),
            ] {
                let req = Request::builder().uri("/")
                    .header("cookie", format!("{}={cookie}",app.config.session_cookie))
                    .header("x-forwarded-for", ip.to_string())
                    .header("x-porthub-machine-id",id.to_hex())
                    .header("x-porthub-machine-token", token)
                    .body(Body::empty())?;
                assert_eq!(router.clone().oneshot(req).await?.status(),status);
            }
            let transfers = crate::file_relay::router().with_state(app.clone());
            let response = transfers.oneshot(Request::post("/api/transfers")
                .header("x-transfer-size", "100").body(Body::empty())?).await?;
            let body = to_bytes(response.into_body(), 256).await?;
            let (slot, key) = std::str::from_utf8(&body)?.trim().split_once(' ').unwrap();
            for (method, path, secret, expected) in [
                ("GET", format!("/api/transfers/{slot}/next"), key, true),
                ("PUT", format!("/api/transfers/{slot}/chunks/part"), key, true),
                ("GET", format!("/api/transfers/{slot}/next"), "wrong", false),
                ("GET", "/api/transfers/another/next".into(), key, false),
                ("GET", format!("/api/transfers/{slot}/file"), key, false),
                ("POST", "/api/transfers".into(), key, false),
                ("GET", "/".into(), key, false),
            ] {
                let mut req = Request::builder().method(method).uri(path)
                    .header("x-transfer-key", secret).body(Body::empty())?;
                assert_eq!(known(&app, &mut req).await.map_err(|e| anyhow::anyhow!(e.detail))?, expected);
            }
            Ok(())
        }.await;
        db.drop().await?;
        result
    }
}
