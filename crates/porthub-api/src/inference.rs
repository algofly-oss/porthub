//! Authenticated control plane and public ingress for the inference executor.
//! The private listener belongs to the executor and is never selected by HTTP headers.
use crate::{
    auth,
    error::{ApiError, ApiResult},
    routes::access::check_origin,
    App,
};
use axum::{
    body::{to_bytes, Body},
    extract::{Path, Request, State},
    http::{header, StatusCode},
    response::Response,
    routing::{any, post},
    Router,
};
use std::sync::{Arc, OnceLock};

pub fn router() -> Router<Arc<App>> {
    Router::new()
        .route("/api/inference/admin/{*path}", any(manage))
        .route("/api/inference/reveal/{gid}/{kind}/{id}", post(reveal))
        .route("/api/inference/g/{*path}", any(invoke))
        .route("/api/inference/{slug}/v1/{*operation}", any(invoke_named))
}

async fn manage(
    State(app): State<Arc<App>>,
    Path(path): Path<String>,
    req: Request,
) -> ApiResult<Response> {
    check_origin(req.headers(), req.method())?;
    let user = auth::current_user(&app, req.headers()).await?;
    if user.get_str("role").unwrap_or("") != "admin" {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "Administrator access required",
        ));
    }
    let owner = user
        .get_object_id("_id")
        .map_err(|_| ApiError::unauthenticated())?;
    forward("manage", path, req, Some(owner.to_hex())).await
}

async fn reveal(
    State(app): State<Arc<App>>,
    Path((gid, kind, id)): Path<(String, String, String)>,
    req: Request,
) -> ApiResult<Response> {
    let user = auth::current_user(&app, req.headers()).await?;
    if user.get_str("role") != Ok("admin") {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "Administrator access required"));
    }
    if !matches!(kind.as_str(), "keys" | "providers") {
        return Err(ApiError::bad_request("Unknown credential type."));
    }
    auth::secret_access::require(&app, req.headers(), &format!("inference-gateway:{gid}")).await?;
    let owner = user.get_object_id("_id").map_err(|_| ApiError::unauthenticated())?;
    forward("disclose", format!("{gid}/{kind}/{id}"), req, Some(owner.to_hex())).await
}

async fn invoke(Path(path): Path<String>, req: Request) -> ApiResult<Response> {
    forward("public", path, req, None).await
}

async fn invoke_named(
    Path((slug, operation)): Path<(String, String)>,
    req: Request,
) -> ApiResult<Response> {
    forward("named", format!("{slug}/v1/{operation}"), req, None).await
}

fn unavailable() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "Inference executor unavailable",
    )
}

async fn forward(
    prefix: &str,
    path: String,
    req: Request,
    owner: Option<String>,
) -> ApiResult<Response> {
    if path.len() > 300
        || !path.split('/').all(|s| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
    {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "Unknown inference route",
        ));
    }
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    let client = CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .unix_socket("/run/porthub-inference/executor.sock")
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("Unix HTTP client")
    });
    let mut url = reqwest::Url::parse("http://localhost/").map_err(|_| unavailable())?;
    url.set_path(&format!("/{prefix}/{path}"));
    url.set_query(req.uri().query());
    let mut upstream = client.request(req.method().clone(), url);
    if let Some(owner) = owner {
        upstream = upstream.header("x-inference-owner", owner);
    } else if let Some(token) = req.headers().get(header::AUTHORIZATION) {
        upstream = upstream.header(header::AUTHORIZATION, token);
    }
    let max = if prefix == "manage" {
        512 * 1024
    } else {
        32 * 1024 * 1024
    };
    let body = to_bytes(req.into_body(), max).await.map_err(|_| {
        ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "Request exceeds gateway limit",
        )
    })?;
    let result = upstream
        .header(header::CONTENT_TYPE, "application/json")
        .body(body)
        .send()
        .await
        .map_err(|_| unavailable())?;
    let mut response = Response::builder()
        .status(result.status())
        .header(header::CACHE_CONTROL, "no-store")
        .header("x-accel-buffering", "no");
    if let Some(ct) = result.headers().get(header::CONTENT_TYPE) {
        response = response.header(header::CONTENT_TYPE, ct);
    }
    let stream = futures_util::stream::try_unfold(result, |mut r| async move {
        Ok::<_, reqwest::Error>(r.chunk().await?.map(|chunk| (chunk, r)))
    });
    response
        .body(Body::from_stream(stream))
        .map_err(|_| unavailable())
}
