//! Short-lived staging for large uploads from enrolled agents.
use super::*;
use axum::{body::Bytes, routing::put};
use mongodb::bson::oid::ObjectId;
use sha2::{Digest, Sha256};
use std::{collections::HashMap, time::Duration};
use tokio::sync::Mutex;

const PART: usize = 1024 * 1024;
type Key = (ObjectId, String, String);

struct Parts {
    _expiry: tokio::sync::oneshot::Sender<()>,
    size: usize,
    digest: String,
    slots: Vec<Option<Bytes>>,
}

#[derive(Default)]
pub(crate) struct Staging(Mutex<HashMap<Key, Parts>>);

pub(super) fn router() -> Router<Arc<App>> {
    Router::new()
        .route("/api/machines/client/images/{id}/parts/{index}", put(part))
        .route("/api/machines/client/images/{id}/complete", post(complete))
        .layer(DefaultBodyLimit::max(PART))
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> ApiResult<&'a str> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError::bad_request("Missing upload header"))
}

async fn owner(app: &App, headers: &HeaderMap, id: String) -> ApiResult<(Key, Option<String>)> {
    if !valid_id(&id) {
        return Err(ApiError::bad_request("Invalid upload identity"));
    }
    let machine = header(headers, "x-porthub-machine")?;
    let token = header(headers, "authorization")?
        .strip_prefix("Bearer ")
        .ok_or_else(ApiError::unauthenticated)?;
    let (owner, name) = identity(app, headers, Some(machine), Some(token)).await?;
    Ok(((owner, machine.to_owned(), id), name))
}

async fn part(
    State(app): State<Arc<App>>,
    Path((id, index)): Path<(String, usize)>,
    headers: HeaderMap,
    bytes: Bytes,
) -> ApiResult<StatusCode> {
    let (key, _) = owner(&app, &headers, id).await?;
    let size: usize = header(&headers, "x-porthub-image-size")?
        .parse()
        .map_err(|_| invalid())?;
    let digest = header(&headers, "x-porthub-image-sha256")?;
    if !(1..=MAX_BYTES).contains(&size)
        || index >= size.div_ceil(PART)
        || bytes.len() != PART.min(size - index * PART)
        || digest.len() != 64
        || !digest
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(invalid());
    }
    let mut staging = app.staged_images.0.lock().await;
    if !staging.contains_key(&key) {
        if staging.len() >= 4 || staging.keys().filter(|k| k.0 == key.0).count() >= 2 {
            return Err(ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "Image uploads are busy",
            ));
        }
        let (expiry, cancelled) = tokio::sync::oneshot::channel();
        staging.insert(
            key.clone(),
            Parts {
                _expiry: expiry,
                size,
                digest: digest.into(),
                slots: vec![None; size.div_ceil(PART)],
            },
        );
        let weak = Arc::downgrade(&app);
        let expiry_key = key.clone();
        let expiry_digest = digest.to_owned();
        tokio::spawn(async move {
            if tokio::time::timeout(Duration::from_secs(360), cancelled)
                .await
                .is_ok()
            {
                return;
            }
            if let Some(app) = weak.upgrade() {
                let mut staging = app.staged_images.0.lock().await;
                if staging
                    .get(&expiry_key)
                    .is_some_and(|p| p.digest == expiry_digest)
                {
                    staging.remove(&expiry_key);
                }
            }
        });
    }
    let parts = staging.get_mut(&key).unwrap();
    if parts.size != size
        || parts.digest != digest
        || parts.slots[index]
            .as_ref()
            .is_some_and(|existing| existing != &bytes)
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "Upload part conflicts with previous request",
        ));
    }
    parts.slots[index] = Some(bytes);
    Ok(StatusCode::NO_CONTENT)
}

async fn complete(
    State(app): State<Arc<App>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let _lifecycle = app.account_lifecycle.read().await;
    let (key, name) = owner(&app, &headers, id.clone()).await?;
    static PUBLISHING: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);
    let _permit = PUBLISHING
        .acquire()
        .await
        .expect("publish semaphore is never closed");
    let mut staging = app.staged_images.0.lock().await;
    if staging
        .get(&key)
        .is_some_and(|p| p.slots.iter().any(Option::is_none))
    {
        return Err(ApiError::new(StatusCode::CONFLICT, "Upload is incomplete"));
    }
    let parts = staging.remove(&key);
    drop(staging);
    if let Some(parts) = parts {
        let mut image = Vec::with_capacity(parts.size);
        for slot in parts.slots.into_iter().flatten() {
            image.extend_from_slice(&slot);
        }
        if format!("{:x}", Sha256::digest(&image)) != parts.digest {
            return Err(invalid());
        }
        return publish(
            &app,
            key.0,
            name,
            true,
            Some(id),
            "Clipboard image".into(),
            image,
        )
        .await;
    }
    let row = app
        .collection(COLLECTION)
        .find_one(doc! {"_id":id,"owner_id":key.0})
        .projection(doc! {"data":0})
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::CONFLICT, "Upload expired or incomplete"))?;
    Ok(Json(metadata(&app, &row)))
}
