//! TOTP enrollment and a password-verified, short-lived second login factor.
//! An opaque challenge cannot authenticate any existing session-protected route.
use super::{current_user, issue_session, with_cookie};
use crate::{
    domain::{accounts, workspaces::token_digest},
    error::{ApiError, ApiResult},
    routes::access::check_origin,
    store, App,
};
use axum::{
    extract::{DefaultBodyLimit, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use data_encoding::{BASE32_NOPAD, HEXUPPER};
use mongodb::{
    bson::{doc, oid::ObjectId, spec::BinarySubtype, Binary, DateTime, Document},
    options::ReturnDocument,
};
use rand::{rngs::OsRng, RngCore};
use ring::{
    aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM},
    hmac,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;
const RECORDS: &str = "account_authenticators";
const WINDOW_MS: i64 = 300_000;
const MAX_ATTEMPTS: i64 = 10;
const CHALLENGE_ATTEMPTS: i32 = 5;
const PERIOD: i64 = 30;
fn invalid() -> ApiError {
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "Invalid or expired verification code.",
    )
}
fn unavailable() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "Authenticator unavailable.",
    )
}
fn limited() -> ApiError {
    ApiError::new(
        StatusCode::TOO_MANY_REQUESTS,
        "Too many attempts. Try again in five minutes.",
    )
    .header("retry-after", "300")
}
fn owner(d: &Document) -> ApiResult<ObjectId> {
    d.get_object_id("_id")
        .map_err(|_| ApiError::unauthenticated())
}
fn now() -> i64 {
    DateTime::now().timestamp_millis()
}
fn date(ms: i64) -> DateTime {
    DateTime::from_millis(ms)
}
pub(crate) fn router() -> Router<Arc<App>> {
    Router::new()
        .route("/api/auth/2fa", get(status))
        .route("/api/auth/2fa/enroll", post(enroll))
        .route("/api/auth/2fa/confirm", post(confirm))
        .route("/api/auth/2fa/disable", post(disable))
        .route("/api/auth/2fa/recovery", post(regenerate))
        .route("/api/auth/2fa/verify", post(verify))
        .layer(DefaultBodyLimit::max(4096))
        .layer(axum::middleware::from_fn(
            |req: axum::extract::Request, next: axum::middleware::Next| async move {
                let mut r = next.run(req).await;
                r.headers_mut().insert(
                    header::CACHE_CONTROL,
                    HeaderValue::from_static("private, no-store"),
                );
                r
            },
        ))
}
fn random<const N: usize>() -> ApiResult<Zeroizing<[u8; N]>> {
    let mut value = Zeroizing::new([0; N]);
    OsRng
        .try_fill_bytes(value.as_mut())
        .map_err(|_| unavailable())?;
    Ok(value)
}
fn binary(bytes: Vec<u8>) -> Binary {
    Binary {
        subtype: BinarySubtype::Generic,
        bytes,
    }
}
async fn key(app: &App, id: ObjectId) -> ApiResult<LessSafeKey> {
    let bytes = app
        .forward_keys()
        .await
        .map_err(|_| unavailable())?
        .authenticator_key(&id.to_hex())
        .map_err(|_| unavailable())?;
    UnboundKey::new(&AES_256_GCM, bytes.as_ref())
        .map(LessSafeKey::new)
        .map_err(|_| unavailable())
}
fn seal(k: &LessSafeKey, id: ObjectId, secret: &[u8]) -> ApiResult<Binary> {
    let nonce = *random::<12>()?;
    let mut buf = Zeroizing::new(secret.to_vec());
    k.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(id.bytes()),
        &mut *buf,
    )
    .map_err(|_| unavailable())?;
    let mut out = nonce.to_vec();
    out.extend_from_slice(&buf);
    Ok(binary(out))
}
fn open(k: &LessSafeKey, id: ObjectId, b: &[u8]) -> ApiResult<Zeroizing<Vec<u8>>> {
    if b.len() != 48 {
        return Err(unavailable());
    }
    let mut buf = Zeroizing::new(b[12..].to_vec());
    let len = k
        .open_in_place(
            Nonce::try_assume_unique_for_key(&b[..12]).map_err(|_| unavailable())?,
            Aad::from(id.bytes()),
            &mut *buf,
        )
        .map_err(|_| unavailable())?
        .len();
    buf.truncate(len);
    Ok(buf)
}
fn otp(secret: &[u8], step: u64) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let tag = hmac::sign(&key, &step.to_be_bytes());
    let b = tag.as_ref();
    let i = usize::from(b[b.len() - 1] & 0xf);
    let n = u32::from_be_bytes(b[i..i + 4].try_into().unwrap()) & 0x7fff_ffff;
    format!("{:06}", n % 1_000_000)
}
fn matching_step(secret: &[u8], code: &str, ms: i64) -> Option<i64> {
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let step = ms / 1000 / PERIOD;
    let mut found = None;
    for s in step - 1..=step + 1 {
        if s >= 0 && bool::from(otp(secret, s as u64).as_bytes().ct_eq(code.as_bytes())) {
            found = Some(s);
        }
    }
    found
}
fn backup(raw: &str) -> Option<String> {
    let code = raw.trim().replace('-', "").to_ascii_uppercase();
    (code.len() == 16 && code.bytes().all(|b| b.is_ascii_hexdigit())).then(|| token_digest(&code))
}
fn recovery_codes() -> ApiResult<(Vec<String>, Vec<String>)> {
    let mut codes = Vec::new();
    let mut digests = Vec::new();
    for _ in 0..10 {
        let raw = HEXUPPER.encode(random::<8>()?.as_ref());
        digests.push(token_digest(&raw));
        codes.push(format!(
            "{}-{}-{}-{}",
            &raw[..4],
            &raw[4..8],
            &raw[8..12],
            &raw[12..]
        ));
    }
    Ok((codes, digests))
}
async fn account(app: &App, h: &HeaderMap) -> ApiResult<Document> {
    check_origin(h, &Method::POST)?;
    current_user(app, h).await
}
async fn status(State(app): State<Arc<App>>, h: HeaderMap) -> ApiResult<Json<Value>> {
    let id = owner(&account(&app, &h).await?)?;
    let record = app
        .collection(RECORDS)
        .find_one(doc! {"_id":id,"enabled":true})
        .projection(doc! {"recovery":1})
        .await?;
    Ok(Json(
        json!({"enabled":record.is_some(),"recoveryCodesRemaining":record.as_ref().and_then(|r|r.get_array("recovery").ok()).map_or(0,Vec::len)}),
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Password {
    password: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Code {
    code: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    password: String,
    code: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Challenge {
    challenge: String,
    code: String,
}
async fn password(d: &Document, p: String) -> ApiResult<()> {
    if p.len() > 256 || !accounts::verify_password(d, p).await? {
        return Err(invalid());
    }
    Ok(())
}

async fn enroll(
    State(app): State<Arc<App>>,
    h: HeaderMap,
    Json(p): Json<Password>,
) -> ApiResult<Json<Value>> {
    let _guard = app.account_lifecycle.read().await;
    let user = account(&app, &h).await?;
    let id = owner(&user)?;
    password(&user, p.password).await?;
    let secret = random::<20>()?;
    let sealed = seal(&key(&app, id).await?, id, secret.as_ref())?;
    let col = app.collection(RECORDS);
    col.update_one(doc! {"_id":id}, doc! {"$setOnInsert":{"enabled":false}})
        .upsert(true)
        .await?;
    let pending = doc! {"id":uuid::Uuid::new_v4().to_string(),"until":date(now()+600_000),"sealed":sealed,"session":token_digest(&super::token(&h,&app))};
    if col
        .update_one(
            doc! {"_id":id,"enabled":{"$ne":true}},
            doc! {"$set":{"pending":pending}},
        )
        .await?
        .matched_count
        == 0
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "An authenticator is already enabled.",
        ));
    }
    let base32 = BASE32_NOPAD.encode(secret.as_ref());
    let label = percent_encoding::utf8_percent_encode(
        store::string(&user, "username"),
        percent_encoding::NON_ALPHANUMERIC,
    );
    Ok(Json(
        json!({"secret":base32,"uri":format!("otpauth://totp/PortHub:{label}?secret={base32}&issuer=PortHub&algorithm=SHA1&digits=6&period=30")}),
    ))
}
// Cap attempts across all challenges and all verification endpoints, across restarts.
async fn budget(app: &App, id: ObjectId) -> ApiResult<()> {
    let col = app.collection(RECORDS);
    col.update_one(
        doc! {"_id":id},
        doc! {"$pull":{"attempts":{"$lte":date(now()-WINDOW_MS)}}},
    )
    .await?;
    let filter = doc! {"_id":id,format!("attempts.{}",MAX_ATTEMPTS-1):{"$exists":false}};
    if col
        .update_one(filter, doc! {"$push":{"attempts":DateTime::now()}})
        .await?
        .matched_count
        != 1
    {
        return Err(limited());
    }
    Ok(())
}
async fn confirm(
    State(app): State<Arc<App>>,
    h: HeaderMap,
    Json(p): Json<Code>,
) -> ApiResult<Json<Value>> {
    account(&app, &h).await?;
    let _guard = app.account_lifecycle.write().await;
    let user = account(&app, &h).await?;
    let id = owner(&user)?;
    let col = app.collection(RECORDS);
    let session = token_digest(&super::token(&h, &app));
    let record=col.find_one(doc!{"_id":id,"enabled":false,"pending.session":session,"pending.until":{"$gt":DateTime::now()}}).await?.ok_or_else(invalid)?;
    budget(&app, id).await?;
    let pending = record.get_document("pending").map_err(|_| invalid())?;
    let sealed = pending
        .get_binary_generic("sealed")
        .map_err(|_| unavailable())?;
    let secret = open(&key(&app, id).await?, id, sealed)?;
    let step = matching_step(&secret, p.code.trim(), now()).ok_or_else(invalid)?;
    let (codes, hashes) = recovery_codes()?;
    let changed=col.update_one(doc!{"_id":id,"enabled":false,"pending.id":pending.get_str("id").map_err(|_|invalid())?,"pending.until":{"$gt":DateTime::now()}},
        doc!{"$set":{"enabled":true,"sealed":binary(sealed.clone()),"epoch":uuid::Uuid::new_v4().to_string(),"last_step":step,"recovery":hashes},"$unset":{"pending":"","attempts":"","challenges":""}}).await?;
    if changed.matched_count != 1 {
        return Err(invalid());
    }
    Ok(Json(json!({"recoveryCodes":codes})))
}
pub(crate) async fn after_primary(
    app: &App,
    h: &HeaderMap,
    user: &Document,
    success: Value,
) -> ApiResult<Response> {
    let id = owner(user)?;
    let secret = BASE32_NOPAD.encode(random::<24>()?.as_ref());
    let ticket = format!("{id}.{secret}");
    let challenge = doc! {"hash":token_digest(&secret),"until":date(now()+WINDOW_MS),"tries":0,"primary":token_digest(&accounts::password_hash(user))};
    let updated = app
        .collection(RECORDS)
        .update_one(
            doc! {"_id":id,"enabled":true},
            doc! {"$push":{"challenges":{"$each":[challenge],"$slice":-8}}},
        )
        .await?;
    if updated.matched_count == 1 {
        return Ok((
            [(header::CACHE_CONTROL, "private, no-store")],
            Json(json!({"requiresTwoFactor":true,"challenge":ticket})),
        )
            .into_response());
    }
    crate::login_backoff::finish(app, user).await?;
    Ok(with_cookie(
        success,
        issue_session(app, h, &id.to_hex()).await?,
    ))
}
enum Action<'a> {
    Login(&'a str),
    Disable,
    Recovery,
    Reveal,
}
async fn consume(
    app: &App,
    id: ObjectId,
    record: &Document,
    code: &str,
    action: Action<'_>,
) -> ApiResult<Option<Vec<String>>> {
    let epoch = record.get_str("epoch").map_err(|_| invalid())?;
    let mut f = doc! {"_id":id,"epoch":epoch,"enabled":true};
    let mut set = doc! {};
    let mut pull = doc! {};
    let mut unset = doc! {};
    let mut codes = None;
    if let Some(hash) = backup(code) {
        if !record
            .get_array("recovery")
            .ok()
            .is_some_and(|a| a.iter().any(|v| v.as_str() == Some(&hash)))
        {
            return Err(invalid());
        }
        f.insert("recovery", &hash);
        pull.insert("recovery", hash);
    } else {
        let sealed = record
            .get_binary_generic("sealed")
            .map_err(|_| unavailable())?;
        let secret = open(&key(app, id).await?, id, sealed)?;
        let step = matching_step(&secret, code.trim(), now()).ok_or_else(invalid)?;
        f.insert("last_step", doc! {"$lt":step});
        set.insert("last_step", step);
    }
    match action {
        Action::Reveal => {},
        Action::Login(challenge) => {
            f.insert(
                "challenges",
                doc! {"$elemMatch":{"hash":challenge,"until":{"$gt":DateTime::now()}}},
            );
            pull.insert("challenges", doc! {"hash":challenge});
        }
        Action::Recovery => {
            let (plain, hashes) = recovery_codes()?;
            codes = Some(plain);
            pull.remove("recovery");
            set.insert("recovery", hashes);
            unset.insert("challenges", "");
        }
        Action::Disable => {
            set = doc! {"enabled":false};
            pull.clear();
            unset = doc! {"challenges":"","sealed":"","last_step":"","epoch":"","recovery":"","pending":""};
        }
    }
    let mut update = doc! {};
    if !set.is_empty() {
        update.insert("$set", set);
    }
    if !pull.is_empty() {
        update.insert("$pull", pull);
    }
    if !unset.is_empty() {
        update.insert("$unset", unset);
    }
    if app
        .collection(RECORDS)
        .update_one(f, update)
        .await?
        .matched_count
        != 1
    {
        return Err(invalid());
    }
    Ok(codes)
}
async fn verify(
    State(app): State<Arc<App>>,
    h: HeaderMap,
    Json(p): Json<Challenge>,
) -> ApiResult<Response> {
    check_origin(&h, &Method::POST)?;
    app.auth_limits.second_factor(&h)?;
    let _guard = app.account_lifecycle.read().await;
    let (id, raw) = p.challenge.split_once('.').ok_or_else(invalid)?;
    let id = ObjectId::parse_str(id).map_err(|_| invalid())?;
    if raw.len() != 39
        || !raw
            .bytes()
            .all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b))
    {
        return Err(invalid());
    }
    let hash = token_digest(raw);
    let col = app.collection(RECORDS);
    let row=col.find_one_and_update(doc!{"_id":id,"enabled":true,"challenges":{"$elemMatch":{"hash":&hash,"until":{"$gt":DateTime::now()},"tries":{"$lt":CHALLENGE_ATTEMPTS}}}},doc!{"$inc":{"challenges.$.tries":1}}).return_document(ReturnDocument::After).await?.ok_or_else(invalid)?;
    budget(&app, id).await?;
    let user = app
        .collection("users")
        .find_one(doc! {"_id":id,"account_deletion":{"$exists":false}})
        .await?
        .ok_or_else(invalid)?;
    let current = token_digest(&accounts::password_hash(&user));
    if !row
        .get_array("challenges")
        .ok()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_document())
        .any(|d| {
            d.get_str("hash") == Ok(hash.as_str()) && d.get_str("primary") == Ok(current.as_str())
        })
    {
        return Err(invalid());
    }
    crate::login_backoff::allowed(&user)?;
    if let Err(error) = consume(&app, id, &row, &p.code, Action::Login(&hash)).await {
        if error.status == StatusCode::UNAUTHORIZED {
            let delay = crate::login_backoff::failed(&app, &user).await?;
            drop(_guard);
            tokio::time::sleep(delay).await;
        }
        return Err(error);
    }
    crate::login_backoff::finish(&app, &user).await?;
    Ok(with_cookie(
        json!({"msg":"success"}),
        issue_session(&app, &h, &id.to_hex()).await?,
    ))
}
async fn settings_proof(
    app: &App,
    h: &HeaderMap,
    p: Proof,
    action: Action<'_>,
) -> ApiResult<Json<Value>> {
    let user = account(app, h).await?;
    let id = owner(&user)?;
    let row = app
        .collection(RECORDS)
        .find_one(doc! {"_id":id,"enabled":true})
        .await?
        .ok_or_else(invalid)?;
    budget(app, id).await?;
    password(&user, p.password).await?;
    let _guard = app.account_lifecycle.write().await;
    let current = account(app, h).await?;
    if owner(&current)? != id || accounts::password_hash(&current) != accounts::password_hash(&user)
    {
        return Err(invalid());
    }
    let codes = consume(app, id, &row, &p.code, action).await?;
    Ok(Json(match codes {
        Some(codes) => json!({"recoveryCodes":codes}),
        None => json!({"enabled":false}),
    }))
}
async fn disable(
    State(app): State<Arc<App>>,
    h: HeaderMap,
    Json(p): Json<Proof>,
) -> ApiResult<Json<Value>> {
    settings_proof(&app, &h, p, Action::Disable).await
}
async fn regenerate(
    State(app): State<Arc<App>>,
    h: HeaderMap,
    Json(p): Json<Proof>,
) -> ApiResult<Json<Value>> {
    settings_proof(&app, &h, p, Action::Recovery).await
}

pub(crate) async fn require_session_for_deletion(
    app: &App,
    h: &HeaderMap,
    id: ObjectId,
) -> ApiResult<()> {
    check_origin(h, &Method::DELETE)?;
    if super::user_id(app, &super::token(h, app)).await?.as_deref() != Some(id.to_hex().as_str()) {
        return Err(ApiError::new(StatusCode::UNAUTHORIZED,"Sign in to this account to confirm deletion."));
    }
    Ok(())
}

#[cfg(test)]
#[path = "two_factor/tests.rs"]
mod tests;

/// Step-up verification for credential disclosure. Recovery codes are deliberately
/// excluded: enabled accounts must supply a current authenticator code.
pub(crate) async fn disclosure_policy(app: &App, user: &Document) -> ApiResult<(bool, String)> {
    let row = app.collection(RECORDS).find_one(doc! {"_id":owner(user)?,"enabled":true}).await?;
    let epoch = row.as_ref().and_then(|r|r.get_str("epoch").ok()).unwrap_or("");
    Ok((row.is_some(), token_digest(&format!("{}:{epoch}", accounts::password_hash(user)))))
}
pub(crate) async fn disclosure_proof(app: &App, user: &Document, proof: String) -> ApiResult<()> {
    let id = owner(user)?;
    // Also maintain an attempt budget for accounts without an authenticator.
    app.collection(RECORDS).update_one(doc! {"_id":id}, doc! {"$setOnInsert":{"enabled":false}}).upsert(true).await?;
    budget(app, id).await?;
    if let Some(row) = app.collection(RECORDS).find_one(doc! {"_id":id,"enabled":true}).await? {
        if proof.len() > 16 || backup(&proof).is_some() { return Err(invalid()); }
        consume(app, id, &row, &proof, Action::Reveal).await?;
        Ok(())
    } else {
        password(user, proof).await.map_err(|_| ApiError::new(StatusCode::UNAUTHORIZED, "Incorrect account password."))
    }
}
