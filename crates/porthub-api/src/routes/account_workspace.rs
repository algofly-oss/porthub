//! Account-owned UI state. Revision checks prevent a stale device overwriting another.
use super::*;
use axum::extract::Path;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Update { revision: i64, state: Value }

fn field(section: &str) -> ApiResult<String> {
    match section {
        "terminals" | "keyboard" => Ok(format!("ui_state.{section}")),
        _ => Err(ApiError::new(StatusCode::NOT_FOUND, "Unknown workspace.")),
    }
}
fn view(user: &Document, section: &str) -> Value {
    let saved = user.get_document("ui_state").ok().and_then(|v| v.get_document(section).ok());
    json!({"revision":saved.and_then(|v|v.get_i64("revision").ok()).unwrap_or(0),
        "state":saved.and_then(|v|v.get_str("json").ok()).and_then(|v|serde_json::from_str::<Value>(v).ok())})
}
fn validate(section: &str, state: &Value) -> ApiResult<String> {
    let object = state.as_object().ok_or_else(||ApiError::bad_request("Expected workspace state."))?;
    let allowed: &[&str] = if section == "terminals" { &["layout", "titles", "recent"] } else { &["layout", "padView", "preferences"] };
    if object.keys().any(|key|!allowed.contains(&key.as_str())) { return Err(ApiError::bad_request("Unknown workspace field.")) }
    if section == "terminals" {
        let layout = &state["layout"];
        let groups = layout["groups"].as_array().ok_or_else(||ApiError::bad_request("Expected terminal groups."))?;
        let refs = layout["sessionRefs"].as_array().ok_or_else(||ApiError::bad_request("Expected terminal references."))?;
        if groups.len() > 512 || refs.len() > 512 || !layout["active"].is_string()
            || !state["titles"].is_object() || !state["recent"].is_object()
            || groups.iter().any(|g| !g["id"].is_string() || !g["focus"].is_string() || g["ids"].as_array().is_none_or(|ids| ids.len() > 512 || ids.iter().any(|v|!v.is_string())))
            || refs.iter().any(|r| !r["id"].is_string() || !r["hostId"].is_string()) {
            return Err(ApiError::bad_request("Invalid terminal workspace."))
        }
    }
    let encoded = serde_json::to_string(state).map_err(|_|ApiError::bad_request("Invalid workspace."))?;
    if encoded.len() > 256 * 1024 { return Err(ApiError::bad_request("Workspace is too large.")) }
    Ok(encoded)
}
pub(super) async fn get(State(app): State<Arc<App>>, headers: HeaderMap, Path(section): Path<String>) -> ApiResult<Json<Value>> {
    field(&section)?;
    let user = auth::current_user(&app, &headers).await?;
    Ok(Json(view(&user, &section)))
}
pub(super) async fn put(State(app): State<Arc<App>>, headers: HeaderMap, Path(section): Path<String>, Json(update): Json<Update>) -> ApiResult<Json<Value>> {
    crate::routes::access::check_origin(&headers, &axum::http::Method::PUT)?;
    let field = field(&section)?;
    if !(0..i64::MAX).contains(&update.revision) { return Err(ApiError::bad_request("Invalid workspace revision.")) }
    let encoded = validate(&section, &update.state)?;
    let user = auth::current_user(&app, &headers).await?;
    let revision_field = format!("{field}.revision");
    let mut filter = doc!{"_id":user.get("_id"),"account_deletion":{"$exists":false}};
    if update.revision == 0 { filter.insert(&revision_field, doc!{"$exists":false}); }
    else { filter.insert(&revision_field, update.revision); }
    let mut changes = Document::new();
    changes.insert(&field, doc!{"revision":update.revision+1,"json":encoded});
    let updated = app.collection("users").find_one_and_update(filter, doc!{"$set":changes})
        .return_document(mongodb::options::ReturnDocument::After).await?
        .ok_or_else(||ApiError::new(StatusCode::CONFLICT,"Workspace changed on another device. Reload and merge your changes."))?;
    Ok(Json(view(&updated, &section)))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_workspace_and_no_credentials() {
        let state = json!({"layout":{"groups":[],"active":"catalog","sessionRefs":[]},"titles":{},"recent":{}});
        assert!(validate("terminals", &state).is_ok());
        let mut invalid=state.clone(); invalid["password"]=json!("secret");
        assert!(validate("terminals", &invalid).is_err());
        invalid=state.clone(); invalid["layout"]["groups"]=json!([{}]);
        assert!(validate("terminals", &invalid).is_err());
        assert!(field("users.password").is_err());
        assert_eq!(view(&doc!{}, "terminals"), json!({"revision":0,"state":null}));
    }
    #[tokio::test]
    #[ignore = "requires isolated PORTHUB_TEST_MONGO_URI"]
    async fn account_workspace_isolation_conflicts_and_restart() -> anyhow::Result<()> {
        use anyhow::ensure;
        use mongodb::bson::oid::ObjectId;
        let mongo = mongodb::Client::with_uri_str(std::env::var("PORTHUB_TEST_MONGO_URI")?).await?;
        let db = mongo.database(&format!("ph_ui_sync_{}",uuid::Uuid::new_v4().simple()));
        let app=Arc::new(App::new(Default::default(),db.clone()));
        let a=ObjectId::new(); let b=ObjectId::new();
        for (id,tokens) in [(a,vec!["device-a","device-b"]),(b,vec!["other-account"])] {
            app.collection("users").insert_one(doc!{"_id":id}).await?;
            for token in tokens { app.collection("user_sessions").insert_one(doc!{"_id":token,"user_id":id.to_hex()}).await?; }
        }
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let url=format!("http://{}/api/auth/ui-state/terminals",listener.local_addr()?);
        let serve=tokio::spawn(async move { axum::serve(listener,super::super::router().with_state(app)).await });
        let http=reqwest::Client::new();
        let result=async {
            ensure!(http.get(&url).send().await?.status().is_client_error());
            let read=|token:&str|http.get(&url).header("Cookie",format!("porthub_session={token}"));
            let initial:Value=read("device-a").send().await?.error_for_status()?.json().await?;
            ensure!(initial["revision"]==0 && initial["state"].is_null());
            let state=json!({"layout":{"groups":[],"active":"catalog","sessionRefs":[]},"titles":{"terminal:test":"Build"},"recent":{}});
            let save=|token:&str,revision:i64|http.put(&url).header("Cookie",format!("porthub_session={token}")).json(&json!({"revision":revision,"state":state}));
            ensure!(save("device-a",0).send().await?.status().is_success());
            let second:Value=read("device-b").send().await?.error_for_status()?.json().await?;
            ensure!(second["state"]==state && second["revision"]==1);
            ensure!(save("device-b",0).send().await?.status()==StatusCode::CONFLICT);
            let foreign:Value=read("other-account").send().await?.error_for_status()?.json().await?;
            ensure!(foreign["state"].is_null());
            ensure!(save("device-a",1).header("Origin","https://attacker.invalid").header("Host","porthub.invalid").send().await?.status().is_client_error());
            // A new gateway App sees the same database state with no browser cache.
            let restarted=Arc::new(App::new(Default::default(),db.clone()));
            let mut headers=HeaderMap::new();headers.insert("Cookie","porthub_session=device-b".parse()?);
            let restored=get(State(restarted),headers,Path("terminals".into())).await.map_err(|_|anyhow::anyhow!("Could not reload persisted workspace"))?.0;
            ensure!(restored==second);
            Ok::<(),anyhow::Error>(())
        }.await;
        serve.abort();db.drop().await?;mongo.shutdown().await;
        result
    }
}
