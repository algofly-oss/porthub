//! Short-lived, session- and resource-scoped permission to disclose credentials.
use crate::{auth, domain::workspaces::token_digest, error::{ApiError, ApiResult}, routes::access::check_origin, App};
use axum::{extract::{State, DefaultBodyLimit}, http::{HeaderMap, Method, StatusCode}, routing::get, Json, Router};
use mongodb::bson::{doc, oid::ObjectId, DateTime, Document, Bson};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use rand::{rngs::OsRng, RngCore};

pub fn router() -> Router<Arc<App>> {
    Router::new().route("/api/auth/secret-access", get(method).post(unlock))
        .layer(DefaultBodyLimit::max(4096))
        .layer(axum::middleware::from_fn(|req: axum::extract::Request, next: axum::middleware::Next| async move {
            let mut r = next.run(req).await;
            r.headers_mut().insert("cache-control", "private, no-store".parse().unwrap()); r
        }))
}
async fn method(State(app): State<Arc<App>>, h: HeaderMap) -> ApiResult<Json<Value>> {
    check_origin(&h, &Method::POST)?;
    let user = auth::current_user(&app, &h).await?;
    let (totp, _) = auth::two_factor::disclosure_policy(&app, &user).await?;
    Ok(Json(json!({"method":if totp {"totp"} else {"password"}})))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof { scope: String, proof: String }
fn parse_scope(scope: &str) -> ApiResult<(&str, ObjectId)> {
    let (kind, id) = scope.split_once(':').ok_or_else(|| ApiError::bad_request("Invalid credential scope."))?;
    if !matches!(kind, "machine" | "ssh-host" | "inference-gateway") { return Err(ApiError::bad_request("Invalid credential scope.")); }
    let id = ObjectId::parse_str(id).map_err(|_| ApiError::bad_request("Invalid credential scope."))?;
    if scope != format!("{kind}:{}", id.to_hex()) { return Err(ApiError::bad_request("Invalid credential scope.")); }
    Ok((kind,id))
}
async fn unlock(State(app): State<Arc<App>>, h: HeaderMap, Json(p): Json<Proof>) -> ApiResult<Json<Value>> {
    check_origin(&h, &Method::POST)?;
    let (kind,id) = parse_scope(&p.scope)?;
    let _guard = app.account_lifecycle.write().await;
    let user = auth::current_user(&app, &h).await?;
    if kind == "inference-gateway" {
        // The inference executor enforces gateway ownership on each disclosure.
        if user.get_str("role") != Ok("admin") {
            return Err(ApiError::new(StatusCode::FORBIDDEN, "Administrator access required"));
        }
    } else {
        let collection = if kind == "machine" {"machines"} else {"registered_ssh_credentials"};
        if app.collection(collection).find_one(doc! {"_id":id,"user_id":user.get("_id")}).projection(doc! {"_id":1}).await?.is_none() {
            return Err(ApiError::new(StatusCode::NOT_FOUND, "Host not found."));
        }
    }
    auth::two_factor::disclosure_proof(&app, &user, p.proof).await?;
    let (_, policy) = auth::two_factor::disclosure_policy(&app, &user).await?;
    let mut bytes = [0u8;32];
    OsRng.try_fill_bytes(&mut bytes).map_err(|_| ApiError::new(StatusCode::SERVICE_UNAVAILABLE,"Verification unavailable."))?;
    let token = data_encoding::HEXLOWER.encode(&bytes);
    let until = DateTime::from_millis(DateTime::now().timestamp_millis()+300_000);
    let grant = doc! {"hash":token_digest(&token),"scope":p.scope,"policy":policy,"until":until};
    let saved = app.collection("user_sessions").update_one(doc! {"_id":auth::token(&h,&app),"revoked_at":Bson::Null}, doc! {"$push":{"secret_access":{"$each":[grant],"$slice":-16}}}).await?;
    if saved.matched_count != 1 { return Err(ApiError::unauthenticated()); }
    Ok(Json(json!({"token":token,"expiresAt":until.timestamp_millis()})))
}
pub(crate) fn protected(machine: &Document) -> bool {
    machine.get_bool("has_registered") == Ok(true)
        || machine.get_datetime("last_seen_at").is_ok()
        || machine.get_str("client_version").is_ok_and(|s| !s.is_empty())
        || machine.get_str("client_hostname").is_ok_and(|s| !s.is_empty())
}
pub(crate) async fn require_machine(app: &App, h: &HeaderMap, machine: &Document) -> ApiResult<()> {
    if protected(machine) {
        let id = machine.get_object_id("_id").map_err(|_| ApiError::bad_request("Invalid machine."))?;
        require(app,h,&format!("machine:{id}")).await?;
    }
    Ok(())
}
pub(crate) async fn require(app: &App, h: &HeaderMap, scope: &str) -> ApiResult<()> {
    check_origin(h, &Method::POST)?;
    let user = auth::current_user(app,h).await?;
    let denied = || ApiError::new(StatusCode::FORBIDDEN,"Verify your identity to reveal saved credentials.").header("x-porthub-verification-required","true");
    let token = h.get("x-porthub-secret-access").and_then(|v|v.to_str().ok()).filter(|s|s.len()==64).ok_or_else(denied)?;
    let (_,policy) = auth::two_factor::disclosure_policy(app,&user).await?;
    let grant = doc! {"hash":token_digest(token),"scope":scope,"policy":policy,"until":{"$gt":DateTime::now()}};
    let found = app.collection("user_sessions").find_one(doc! {"_id":auth::token(h,app),"revoked_at":Bson::Null,"secret_access":{"$elemMatch":grant}}).projection(doc! {"_id":1}).await?;
    if found.is_none() { return Err(denied()); }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn registration_is_sticky_and_offline_is_not_fresh() {
        assert!(!protected(&doc! {"client_version":"","last_seen_at":Bson::Null}));
        assert!(protected(&doc! {"has_registered":true,"enabled":false}));
        assert!(protected(&doc! {"last_seen_at":DateTime::from_millis(1),"is_active":false}));
        assert!(protected(&doc! {"client_version":"1.0"}));
    }
    #[test] fn scopes_are_canonical_and_limited() {
        assert!(parse_scope("machine:507f1f77bcf86cd799439011").is_ok());
        assert!(parse_scope("ssh-host:507f1f77bcf86cd799439011").is_ok());
        for s in ["all", "user:507f1f77bcf86cd799439011", "machine:*", "machine:507F1F77BCF86CD799439011"] { assert!(parse_scope(s).is_err()); }
    }
}
#[cfg(test)]
#[path="secret_access/tests.rs"]
mod integration;
