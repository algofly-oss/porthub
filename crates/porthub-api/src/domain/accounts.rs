use crate::{
    error::{ApiError, ApiResult},
    store, App,
};
use futures_util::TryStreamExt;
use mongodb::bson::{doc, spec::BinarySubtype, Binary, Bson, Document};
use mongodb::{options::IndexOptions, IndexModel};
use serde_json::{json, Value};

pub fn password_hash(user: &Document) -> String {
    match user.get("password") {
        Some(Bson::Binary(binary)) => String::from_utf8(binary.bytes.clone()).unwrap_or_default(),
        Some(Bson::String(hash)) => hash.clone(),
        _ => String::new(),
    }
}

pub async fn verify_password(user: &Document, password: String) -> ApiResult<bool> {
    verify_hash(password_hash(user), password).await
}

// Use the production cost for missing accounts. The result can never authorize a user.
pub(crate) async fn verify_login(user: Option<&Document>, password: String) -> ApiResult<bool> {
    const DUMMY: &str = "$2b$12$/r6k.kidUPafIeY4bqv7b.AkRu60k02bogm.z2XV4ow80bqXh/nve";
    let hash = user.map(password_hash).filter(|hash| !hash.is_empty());
    let has_password = hash.is_some();
    let matches = verify_hash(hash.unwrap_or_else(|| DUMMY.to_owned()), password).await?;
    Ok(has_password && matches)
}

// Move the permit into the blocking job so a disconnected request cannot
// release capacity while its bcrypt calculation is still using a CPU.
static PASSWORD_WORK: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(8);

async fn password_work<T: Send + 'static>(job: impl FnOnce() -> T + Send + 'static) -> ApiResult<T> {
    let permit = PASSWORD_WORK.try_acquire().map_err(|_| crate::auth_limits::retry(std::time::Duration::from_secs(1)))?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        job()
    }).await.map_err(|_| ApiError::new(axum::http::StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error"))
}

async fn verify_hash(hash: String, password: String) -> ApiResult<bool> {
    password_work(move || bcrypt::verify(password, &hash).unwrap_or(false)).await
}

pub async fn hash_password(password: String) -> ApiResult<Document> {
    if password.len() > 72 {
        return Err(ApiError::bad_request("Password must be at most 72 bytes"));
    }
    let hash = password_work(move || bcrypt::hash(password, 12)).await?
        .map_err(|_| ApiError::bad_request("Password must be at most 72 bytes"))?;
    let salt = hash.as_bytes()[..29].to_vec();
    Ok(doc! {
        "password": Bson::Binary(Binary { subtype: BinarySubtype::Generic, bytes: hash.into_bytes() }),
        "salt": Bson::Binary(Binary { subtype: BinarySubtype::Generic, bytes: salt }),
    })
}

pub fn valid_terminal_theme(theme: &str) -> bool {
    (1..=64).contains(&theme.len())
        && theme.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub fn preferences(user: &Document) -> Value {
    let prefs = user.get_document("preferences").ok();
    let theme = prefs.and_then(|p| p.get_str("terminal_theme").ok())
        .filter(|theme| valid_terminal_theme(theme)).unwrap_or("default");
    json!({
        "nav_collapsed": prefs.and_then(|p| p.get_bool("nav_collapsed").ok()).unwrap_or(false),
        "color_scheme": prefs.and_then(|p|p.get_str("color_scheme").ok()).filter(|v|matches!(*v,"dark"|"light")),
        "terminal_theme": theme
    })
}

pub fn serialize(user: &Document) -> Value {
    let username = store::string(user, "username");
    let email = store::string(user, "email");
    json!({
        "name":store::field(user,"name"), "username":username,
        "email":if email.is_empty() {username} else {email}, "role":store::field(user,"role"),
        "created_at":store::field(user,"created_at"), "profile_picture":store::field(user,"profile_picture"),
        "has_password":!password_hash(user).is_empty(),
        "preferences":preferences(user),
    })
}

pub async fn reload(app: &App, id: &Bson) -> ApiResult<Document> {
    app.collection("users")
        .find_one(doc! {"_id":id})
        .await?
        .ok_or_else(ApiError::unauthenticated)
}

/// Accept existing unique indexes and upgrade legacy nonunique indexes without
/// replacing an operator's index. Shared by admin and invited provisioning.
pub async fn ensure_unique_usernames(app: &App) -> ApiResult<()> {
    let indexes: Vec<IndexModel> = match app.collection("users").list_indexes().await {
        Ok(cursor) => cursor.try_collect().await?,
        Err(error) if matches!(error.kind.as_ref(),mongodb::error::ErrorKind::Command(command) if command.code==26) => {
            Vec::new()
        }
        Err(error) => return Err(error.into()),
    };
    if indexes.iter().any(|index| {
        index.keys == doc! {"username":1}
            && index.options.as_ref().and_then(|options| options.unique) == Some(true)
    }) {
        return Ok(());
    }
    app.collection("users")
        .create_index(
            IndexModel::builder()
                .keys(doc! {"username":1})
                .options(
                    IndexOptions::builder()
                        .name("porthub_unique_username".to_owned())
                        .unique(true)
                        .build(),
                )
                .build(),
        )
        .await
        .map_err(|error| {
            if store::duplicate(&error) {
                ApiError::new(
                    axum::http::StatusCode::CONFLICT,
                    "Resolve duplicate account emails before creating another account",
                )
            } else {
                error.into()
            }
        })?;
    Ok(())
}

#[cfg(test)]
mod password_capacity_tests {
    use super::*;
    #[tokio::test]
    async fn saturated_pool_never_runs_the_job() {
        let permits = PASSWORD_WORK.acquire_many(8).await.unwrap();
        let result = password_work(|| panic!("saturated pool ran new job")).await;
        assert_eq!(result.err().unwrap().status, axum::http::StatusCode::TOO_MANY_REQUESTS);
        drop(permits);
        assert!(password_work(|| true).await.is_ok());
    }
}
