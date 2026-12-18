//! Owner-only shells retained in this gateway process while browser viewers reconnect.
mod broker;
mod client;
mod image_paste;
mod file_upload;
mod workspace;
mod groups;
mod legacy;
mod route;
mod vault;
pub(crate) mod virtuals;
mod test_connection;
use crate::{
    error::{ApiError, ApiResult},
    routes::access,
    store, App,
};
use axum::{
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, Method, StatusCode},
    routing::get,
    Json, Router,
};
pub use broker::Broker;
#[cfg(unix)]
pub async fn migrate_shares(app: &App, socket: &std::path::Path) -> anyhow::Result<usize> { broker::sharing::migrate(app, socket).await }
pub fn maintain_shares(app: &Arc<App>) { broker::sharing::maintain(app); }
use broker::{Input, Process};
use mongodb::bson::{doc, oid::ObjectId, Document};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;
use uuid::Uuid;

pub fn router() -> Router<Arc<App>> {
    Router::new()
        .merge(broker::sharing::router())
        .route("/api/ssh-hosts/test",axum::routing::post(test_connection::test))
        .route("/api/ssh-hosts", get(vault::list).post(vault::create))
        .route(
            "/api/ssh-hosts/{id}",
            get(vault::get).put(vault::put).delete(vault::remove),
        )
        .route("/api/ssh-hosts/{id}/credentials", axum::routing::delete(vault::forget_credentials).get(vault::reveal_credentials))
        .route("/api/ssh-hosts/{id}/tmux", axum::routing::patch(vault::set_tmux))
        .route("/api/ssh-hosts/{id}/theme", axum::routing::patch(vault::set_theme))
        .route("/api/ssh-groups", axum::routing::post(groups::create))
        .route("/api/ssh-groups/{id}", axum::routing::patch(groups::rename).delete(groups::delete))
        .route("/api/ssh-hosts/{id}/group", axum::routing::patch(groups::assign))
        .route("/api/ssh-sessions", get(broker::list).post(create))
        .route(
            "/api/ssh-sessions/{id}",
            axum::routing::delete(broker::close),
        )
        .route("/api/ssh-sessions/{id}/stream", get(broker::stream))
        .route("/api/ssh-sessions/{id}/tmux", get(broker::tmux_status))
        .route("/api/ssh-sessions/{id}/tmux/scroll", axum::routing::post(broker::scroll_tmux))
        .route("/api/ssh-sessions/{id}/image", axum::routing::post(broker::paste_image).layer(DefaultBodyLimit::disable()))
        .route("/api/ssh-sessions/{id}/workspace", axum::routing::post(broker::workspace).layer(DefaultBodyLimit::max(3 * 1024 * 1024)))
        .route("/api/ssh-sessions/{id}/files", axum::routing::post(broker::upload_file).layer(DefaultBodyLimit::disable()))
        .layer(DefaultBodyLimit::max(2 * 1024 * 1024))
        .layer(axum::middleware::from_fn(
            |req: axum::extract::Request, next: axum::middleware::Next| async move {
                let mut r = next.run(req).await;
                r.headers_mut().insert(
                    axum::http::header::CACHE_CONTROL,
                    axum::http::HeaderValue::from_static("private, no-store"),
                );
                r
            },
        ))
}
pub async fn owner(app: &App, h: &HeaderMap) -> ApiResult<ObjectId> {
    access::check_origin(h, &Method::POST)?;
    let user = crate::auth::current_user(app, h).await?;
    user.get_object_id("_id")
        .map_err(|_| ApiError::unauthenticated())
}
fn missing() -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, "SSH host or session not found.")
}
fn unavailable() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "The SSH connection is unavailable.",
    )
}
async fn machine(app: &App, owner: ObjectId, id: ObjectId) -> ApiResult<Document> {
    app.collection("machines").find_one(doc!{"_id":id,"user_id":owner,"private_owner_revoked":{"$ne":true},"deletion_pending":{"$ne":true},"enabled":{"$ne":false}}).projection(doc!{"name":1,"kind":1,"target_ip":1,"virtual_parent":1,"ssh_group_id":1}).await?.ok_or_else(missing)
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Create {
    host_id: String,
    trusted_host_id: Option<String>,
    trusted_hop_index: Option<usize>,
    cols: u16,
    rows: u16,
    trusted_fingerprint: Option<String>,
    request_id: Option<Uuid>,
    workspace_id: Option<Uuid>,
}
async fn create(
    State(app): State<Arc<App>>,
    h: HeaderMap,
    Json(req): Json<Create>,
) -> ApiResult<Json<Value>> {
    let owner = owner(&app, &h).await?;
    let id = ObjectId::parse_str(&req.host_id).map_err(|_| missing())?;
    let row = vault::row(&app, owner, id).await?.ok_or_else(missing)?;
    let workspace = req.workspace_id.or(req.request_id).unwrap_or_else(Uuid::new_v4);
    let tmux_namespace = row.get_bool("resume_tmux").unwrap_or(true).then(|| {
        let generation = row.get_str("resume_tmux_generation").ok()
            .and_then(|s| Uuid::parse_str(s).ok()).unwrap_or(Uuid::nil());
        format!("{}-{}-{workspace}-{generation}", owner.to_hex(), id.to_hex())
    });
    let machine_id = row.get_object_id("machine_id").ok();
    let name = store::string(&row, "name").to_owned();
    let username = store::string(&row, "username").to_owned();
    let (hops, scope) = vault::resolve(&app, owner, id, row).await?;
    broker::start(
        &app,
        owner,
        id,
        machine_id,
        username,
        name,
        scope,
        crate::auth::token(&h, &app),
        req.request_id,
        workspace,
        req.cols,
        req.rows,
        client::open(&app, owner, hops, &req, tmux_namespace),
    )
    .await
}

#[cfg(all(test, target_os = "linux"))]
mod tests;
