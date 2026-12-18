use crate::{
    auth,
    domain::{accounts, workspaces},
    error::{ApiError, ApiResult},
    input::{ApiBody, Model},
    store, App,
};
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, patch, post, put},
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use mongodb::{
    bson::{doc, DateTime, Document},
};
use serde_json::{json, Value};
use std::sync::{Arc, LazyLock};
#[path = "account_workspace.rs"]
mod workspace;

pub fn router() -> Router<Arc<App>> {
    Router::new()
        .route("/api/auth/signup", post(signup))
        .route("/api/auth/preferences", patch(preferences))
        .route("/api/auth/ui-state/{section}", axum::routing::get(workspace::get).put(workspace::put))
        .route("/api/auth/account", patch(update_account))
        .route("/api/auth/password", patch(update_password))
        .route("/api/auth/settings/password", put(strong_password))
        .route("/api/auth/delete", delete(delete_account))
}

static EMAIL: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"^[^\s@]+@[^\s@]+\.[^\s@]+$").expect("static email expression")
});
static IMAGE: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"^data:([-\w.]+/[-\w.+]+);base64,(.+)$").expect("static data URL expression")
});

fn duplicate(error: &mongodb::error::Error) -> bool {
    match error.kind.as_ref() {
        mongodb::error::ErrorKind::Write(mongodb::error::WriteFailure::WriteError(error)) => {
            error.code == 11000
        }
        mongodb::error::ErrorKind::Command(error) => error.code == 11000,
        _ => false,
    }
}

async fn signup(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    ApiBody(raw): ApiBody,
) -> ApiResult<Response> {
    if auth::user_id(&app, &auth::token(&headers, &app)).await?.is_none() {
        app.auth_limits.creation(&headers)?;
    }
    let mut model = Model::new(raw)?;
    let name = model.required_string("name");
    let mut username = model.required_string("username");
    let password = model.required_string("password");
    let invitation = model
        .optional_string("invitation_token")
        .unwrap_or_default();
    model.finish()?;
    if !invitation.is_empty() {
        let invite = workspaces::valid_invitation(&app, &invitation).await?;
        let email = store::string(&invite, "email");
        if username.trim().to_lowercase() != email {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "Use the email address on the invitation",
            ));
        }
        if name.trim().is_empty()
            || name.chars().count() > 100
            || !(12..=72).contains(&password.len())
        {
            return Err(ApiError::bad_request(
                "Provide a name and a password between 12 and 72 bytes",
            ));
        }
        username = email.to_owned();
        let existing = app.collection("users").find_one(doc! {"username":{"$regex":format!("^{}$",regex::escape(&username)),"$options":"i"}}).await?;
        if existing.is_some() {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "Unable to create this account. Check the details or sign in.",
            ));
        }
    } else {
        let setting = app
            .collection("platform_settings")
            .find_one(doc! {"_id":"platform"})
            .await?;
        let signup_enabled = crate::config::signup_enabled(
            app.config.signup_disabled,
            setting
                .as_ref()
                .and_then(|d| d.get_bool("signup_enabled").ok()),
        );
        if !signup_enabled {
            return Err(ApiError::new(StatusCode::FORBIDDEN, "sign up is disabled"));
        }
    }
    if !(12..=72).contains(&password.len()) {
        return Err(ApiError::bad_request("Password must be between 12 and 72 bytes"));
    }
    accounts::ensure_unique_usernames(&app).await?;
    let mut user = accounts::hash_password(password).await?;
    user.extend(doc! {"name":name,"username":username,"role":"user","created_at":DateTime::now()});
    let inserted = app
        .collection("users")
        .insert_one(&user)
        .await
        .map_err(|error| {
            if duplicate(&error) {
                ApiError::new(
                    StatusCode::CONFLICT,
                    "Unable to create this account. Check the details or sign in.",
                )
            } else {
                error.into()
            }
        })?;
    user.insert("_id", inserted.inserted_id);
    let mut output = json!({"msg":"success"});
    if !invitation.is_empty() {
        output["workspace_id"] =
            json!(workspaces::accept_invitation(&app, &user, &invitation).await?);
    }
    auth::two_factor::after_primary(&app,&headers,&user,output).await
}

async fn preferences(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    ApiBody(raw): ApiBody,
) -> ApiResult<Json<Value>> {
    let fields = raw.as_object().ok_or_else(|| ApiError::bad_request("Expected account preferences."))?;
    let mut changes = mongodb::bson::Document::new();
    for (key, value) in fields {
        match key.as_str() {
            "nav_collapsed" => {
                let collapsed = value.as_bool().ok_or_else(|| ApiError::bad_request("Expected a boolean navigation preference."))?;
                changes.insert("preferences.nav_collapsed", collapsed);
            }
            "terminal_theme" => {
                let theme = value.as_str().filter(|t| accounts::valid_terminal_theme(t))
                    .ok_or_else(|| ApiError::bad_request("Invalid terminal theme ID."))?;
                changes.insert("preferences.terminal_theme", theme);
            }
            "color_scheme" => {
                let scheme = value.as_str().filter(|v| matches!(*v,"dark"|"light"))
                    .ok_or_else(||ApiError::bad_request("Invalid color scheme."))?;
                changes.insert("preferences.color_scheme", scheme);
            }
            _ => return Err(ApiError::bad_request("Unknown account preference.")),
        }
    }
    if changes.is_empty() {return Err(ApiError::bad_request("No account preference supplied."));}
    let user = auth::current_user(&app, &headers).await?;
    let updated = app.collection("users").find_one_and_update(
        doc!{"_id":user.get("_id"),"account_deletion":{"$exists":false}},
        doc!{"$set":changes},
    ).projection(doc!{"preferences":1})
      .return_document(mongodb::options::ReturnDocument::After)
      .await?.ok_or_else(ApiError::unauthenticated)?;
    Ok(Json(accounts::preferences(&updated)))
}

fn picture(model: &mut Model) -> Option<(String, String)> {
    let mut child = model.optional_object("profile_picture")?;
    let data = child.required_string("data_url");
    let filename = child.optional_string("filename").unwrap_or_default();
    child.optional_string("content_type");
    child.optional_integer("size", i64::MIN, i64::MAX);
    model.merge(child);
    Some((data, filename))
}

fn normalize_picture(data: &str, filename: &str) -> ApiResult<Document> {
    let data = data.trim();
    let captures = IMAGE
        .captures(data)
        .ok_or_else(|| ApiError::bad_request("Profile picture must be an image"))?;
    let mut content_type = captures[1].to_lowercase();
    if content_type == "image/jpg" {
        content_type = "image/jpeg".into();
    }
    if !matches!(
        content_type.as_str(),
        "image/png" | "image/jpeg" | "image/webp"
    ) {
        return Err(ApiError::bad_request(
            "Profile picture must be a PNG, JPG, or WebP image",
        ));
    }
    let bytes = STANDARD
        .decode(&captures[2])
        .map_err(|_| ApiError::bad_request("Profile picture could not be read"))?;
    if bytes.is_empty() {
        return Err(ApiError::bad_request("Profile picture is empty"));
    }
    if bytes.len() > 2 * 1024 * 1024 {
        return Err(ApiError::bad_request(
            "Profile picture must be 2 MB or smaller",
        ));
    }
    Ok(
        doc! {"data_url":data,"content_type":content_type,"filename":filename.trim().chars().take(160).collect::<String>(),"size":bytes.len() as i64,"updated_at":DateTime::now()},
    )
}

async fn update_account(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    ApiBody(raw): ApiBody,
) -> ApiResult<Json<Value>> {
    let mut model = Model::new(raw)?;
    let name = model.optional_string("name").unwrap_or_default();
    let email = model
        .optional_string("email")
        .unwrap_or_default()
        .trim()
        .to_lowercase();
    let current_password = model
        .optional_string("current_password")
        .unwrap_or_default();
    let image = picture(&mut model);
    let remove = model
        .optional_bool("remove_profile_picture")
        .unwrap_or(false);
    model.finish()?;
    let user = auth::current_user(&app, &headers).await?;
    let id = user.get("_id").ok_or_else(ApiError::unauthenticated)?;
    let current = store::string(&user, "email");
    let current = if current.is_empty() {
        store::string(&user, "username")
    } else {
        current
    };
    let mut set = Document::new();
    let mut unset = Document::new();
    let name = name.trim();
    if !name.is_empty() && name != store::string(&user, "name") {
        set.insert("name", name);
    }
    if !email.is_empty() && email != current.to_lowercase() {
        if !EMAIL.is_match(&email) {
            return Err(ApiError::bad_request("Enter a valid email address"));
        }
        if current_password.is_empty() {
            return Err(ApiError::bad_request("Current password required"));
        }
        if !accounts::verify_password(&user, current_password).await? {
            return Err(ApiError::bad_request("Incorrect password"));
        }
        if app
            .collection("users")
            .find_one(doc! {"_id":{"$ne":id},"$or":[{"username":&email},{"email":&email}]})
            .await?
            .is_some()
        {
            return Err(ApiError::bad_request("Email already exists"));
        }
        set.insert("username", &email);
        set.insert("email", email);
    }
    if let Some((data, filename)) = image {
        set.insert("profile_picture", normalize_picture(&data, &filename)?);
    } else if remove {
        unset.insert("profile_picture", "");
    }
    let mut update = Document::new();
    if !set.is_empty() {
        update.insert("$set", set);
    }
    if !unset.is_empty() {
        update.insert("$unset", unset);
    }
    if !update.is_empty() {
        app.collection("users")
            .update_one(doc! {"_id":id}, update)
            .await
            .map_err(|error| {
                if duplicate(&error) {
                    ApiError::bad_request("Email already exists")
                } else {
                    error.into()
                }
            })?;
    }
    Ok(Json(accounts::serialize(
        &accounts::reload(&app, id).await?,
    )))
}

fn password_fields(raw: Value) -> ApiResult<(String, String)> {
    let mut model = Model::new(raw)?;
    let current = model.required_string("current_password");
    let next = model.required_string("new_password");
    model.finish()?;
    Ok((current, next))
}

async fn change_password(app: &App, headers: &HeaderMap, user: &Document, next: String) -> ApiResult<()> {
    let password = accounts::hash_password(next).await?;
    let _guard = app.account_lifecycle.write().await;
    let current = auth::current_user(app, headers).await?;
    let id = current.get_object_id("_id").map_err(|_|ApiError::unauthenticated())?;
    if user.get("_id") != current.get("_id") || user.get("password") != current.get("password") {
        return Err(ApiError::bad_request("Account credentials changed. Try again."));
    }
    auth::revoke_except(app,&id.to_hex(),&auth::token(headers,app)).await?;
    app.collection("users").update_one(doc!{"_id":id,"password":user.get("password")},
        doc!{"$set":password,"$unset":{"failed_attempts":"","soft_lock_until":""}}).await?
        .matched_count.eq(&1).then_some(()).ok_or_else(ApiError::unauthenticated)
}

async fn update_password(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    ApiBody(raw): ApiBody,
) -> ApiResult<Json<Value>> {
    let (current, next) = password_fields(raw)?;
    let user = auth::current_user(&app, &headers).await?;
    if current.is_empty() {
        return Err(ApiError::bad_request("Current password required"));
    }
    if !accounts::verify_password(&user, current).await? {
        return Err(ApiError::bad_request("Incorrect password"));
    }
    if next.chars().count() < 8 {
        return Err(ApiError::bad_request(
            "Password must be at least 8 characters",
        ));
    }
    change_password(&app, &headers, &user, next).await?;
    Ok(Json(json!({"msg":"success","has_password":true})))
}

async fn strong_password(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    ApiBody(raw): ApiBody,
) -> ApiResult<Json<Value>> {
    let (current, next) = password_fields(raw)?;
    let user = auth::current_user(&app, &headers).await?;
    if !accounts::verify_password(&user, current.clone()).await? {
        return Err(ApiError::bad_request("Current password is incorrect"));
    }
    if current == next {
        return Err(ApiError::bad_request(
            "New password must be different from the current password",
        ));
    }
    let strong = next.chars().count() >= 8
        && next.chars().any(|c| c.is_ascii_digit())
        && next.chars().any(|c| c.is_ascii_lowercase())
        && next.chars().any(|c| c.is_ascii_uppercase())
        && next.chars().any(|c| !c.is_ascii_alphanumeric());
    if !strong {
        return Err(ApiError::bad_request(
            "New password must include uppercase, lowercase, number, and symbol",
        ));
    }
    change_password(&app, &headers, &user, next).await?;
    Ok(Json(json!({"msg":"password updated"})))
}

async fn delete_account(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    ApiBody(raw): ApiBody,
) -> ApiResult<Response> {
    let mut model = Model::new(raw)?;
    let username = model.required_string("username");
    let password = model.required_string("password");
    model.finish()?;
    let session_required = || ApiError::new(StatusCode::UNAUTHORIZED, "Sign in to this account to confirm deletion.");
    let user = auth::current_user(&app, &headers).await.map_err(|e| if e.status == StatusCode::BAD_REQUEST { session_required() } else { e })?;
    if user.get_str("username").ok() != Some(&username) {
        return Err(session_required());
    }
    if !accounts::verify_password(&user, password).await? {
        return Err(ApiError::bad_request("Password is incorrect"));
    }
    let id = user.get_object_id("_id").map_err(|_|ApiError::unauthenticated())?;
    // Verify before taking the maintenance write gate; unauthenticated bad
    // passwords must not block normal browser requests. Recheck after waiting.
    let _lifecycle = app.account_lifecycle.write().await;
    let current=app.collection("users").find_one(doc! {"_id":id}).await?
        .ok_or_else(||ApiError::bad_request("User not found"))?;
    if accounts::password_hash(&current)!=accounts::password_hash(&user) {
        return Err(ApiError::bad_request("Password changed; confirm with your current password"));
    }
    auth::two_factor::require_session_for_deletion(&app,&headers,id).await?;
    let _connections = app.connection_lock.lock().await;
    let _networks = app.private_network_lock.lock().await;
    crate::account_delete::delete_locked(&app,id).await?;
    Ok(auth::with_cookie(
        json!({"msg":"user deleted"}),
        auth::cookie(&headers, &app, "", 0),
    ))
}
