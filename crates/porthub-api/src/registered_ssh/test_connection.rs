//! Verify the unsaved editor state without publishing a profile or a terminal.
use super::*;
use std::time::Duration;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Confirmation {
    position: usize,
    host: String,
    machine_id: Option<String>,
    port: u16,
    pub(super) fingerprint: String,
}
impl Confirmation {
    pub(super) fn matches(&self, position: usize, hop: &vault::Hop) -> bool {
        self.position == position
            && self.host == hop.host
            && self.port == hop.port
            && self.machine_id == hop.machine_id.map(|id| id.to_hex())
    }
}

#[derive(Clone, Copy)]
pub(super) enum Trust<'a> {
    Saved(&'a Create),
    Draft(&'a [Confirmation]),
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Request {
    existing_host_id: Option<String>,
    profile: vault::Profile,
    #[serde(default)]
    confirmations: Vec<Confirmation>,
}

pub(super) async fn test(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Json(req): Json<Request>,
) -> ApiResult<Json<Value>> {
    let owner = owner(&app, &headers).await?;
    if req.confirmations.len() > 8 {
        return Err(ApiError::bad_request("Too many SSH host confirmations."));
    }
    let existing = req
        .existing_host_id
        .as_deref()
        .map(ObjectId::parse_str)
        .transpose()
        .map_err(|_| missing())?;
    let id = existing.unwrap_or_else(ObjectId::new);
    let _slot = app.registered_shells.acquire_slot()?;
    let (draft, _) = vault::draft(&app, owner, id, req.profile, existing.is_none()).await?;
    let (hops, _) = vault::resolve(&app, owner, id, draft).await?;
    tokio::time::timeout(Duration::from_secs(90), async {
        let (ssh, _parents) =
            route::connect(&app, owner, hops, Trust::Draft(&req.confirmations)).await?;
        let (channel, _banner) = client::open_shell_channel(&ssh, 80, 24).await?;
        channel.close().await.map_err(|_| unavailable())?;
        Ok(Json(json!({"ok":true})))
    })
    .await
    .map_err(|_| unavailable())?
}
