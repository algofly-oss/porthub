use crate::{
    auth_limits::retry,
    error::{ApiError, ApiResult},
    App,
};
use mongodb::{
    bson::{doc, oid::ObjectId, DateTime, Document},
    options::ReturnDocument,
};
use std::{
    collections::{hash_map::RandomState, HashMap},
    hash::BuildHasher,
    sync::Mutex,
    time::{Duration, Instant},
};

const LOCK: Duration = Duration::from_secs(900);

pub(crate) fn delay(failures: i64) -> Duration {
    Duration::from_secs(match failures {
        6..=10 => 2,
        11.. => 15,
        _ => 0,
    })
}

fn eligible(id: ObjectId, now: DateTime) -> Document {
    doc! {"_id":id, "account_deletion":{"$exists":false},
    "$or":[{"soft_lock_until":null},{"soft_lock_until":{"$lte":now}}]}
}

pub(crate) fn allowed(user: &Document) -> ApiResult<()> {
    if let Ok(until) = user.get_datetime("soft_lock_until") {
        let remaining = until.timestamp_millis() - DateTime::now().timestamp_millis();
        if remaining > 0 {
            return Err(retry(Duration::from_millis(remaining as u64)));
        }
    }
    Ok(())
}

// A single conditional update prevents concurrent bad proofs from losing
// increments or extending a lock through repeated requests.
pub(crate) async fn failed(app: &App, user: &Document) -> ApiResult<Duration> {
    let id = user
        .get_object_id("_id")
        .map_err(|_| ApiError::unauthenticated())?;
    let now = DateTime::now();
    let mut filter = eligible(id, now);
    filter.insert("password", user.get("password").cloned());
    let row = app.collection("users").find_one_and_update(filter, vec![
        doc!{"$set":{"failed_attempts":{"$add":[1,{"$cond":[{"$ne":[{"$ifNull":["$soft_lock_until",null]},null]},0,{"$ifNull":["$failed_attempts",0]}]}]}}},
        doc!{"$set":{"soft_lock_until":{"$cond":[{"$gt":["$failed_attempts",20]},DateTime::from_millis(now.timestamp_millis()+LOCK.as_millis() as i64),"$$REMOVE"]}}}
    ]).return_document(ReturnDocument::After).projection(doc!{"failed_attempts":1}).await?;
    Ok(delay(
        row.as_ref()
            .map(|d| i64::from(d.get_i32("failed_attempts").unwrap_or_default()))
            .unwrap_or(21),
    ))
}

// Repeat the eligibility check when issuing a session, including after TOTP.
pub(crate) async fn finish(app: &App, user: &Document) -> ApiResult<()> {
    let id = user
        .get_object_id("_id")
        .map_err(|_| ApiError::unauthenticated())?;
    let mut filter = eligible(id, DateTime::now());
    filter.insert("password", user.get("password").cloned());
    let updated = app
        .collection("users")
        .update_one(
            filter,
            doc! {"$unset":{"failed_attempts":"","soft_lock_until":""}},
        )
        .await?;
    if updated.matched_count == 0 {
        if let Some(current) = app.collection("users").find_one(doc! {"_id":id}).await? {
            allowed(&current)?;
        }
        return Err(ApiError::unauthenticated());
    }
    Ok(())
}

// Apply the same response delays to repeated guesses of nonexistent names.
// Keep only opaque keyed hashes in a bounded, short-lived cache.
#[derive(Default)]
pub(crate) struct MissingAccounts {
    hash: RandomState,
    entries: Mutex<MissingState>,
}
#[derive(Default)]
struct MissingState {
    records: HashMap<u64, (i64, Instant)>,
    sweep: Option<Instant>,
}

impl MissingAccounts {
    pub(crate) fn failed(&self, name: &str) -> Duration {
        let now = Instant::now();
        let mut s = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if s.sweep.is_none_or(|t| now >= t) {
            s.records.retain(|_, (_, until)| *until > now);
            s.sweep = Some(now + Duration::from_secs(30));
        }
        let key = self.hash.hash_one(name);
        if s.records.len() >= 65_536 && !s.records.contains_key(&key) {
            return delay(21);
        }
        let entry = s.records.entry(key).or_insert((0, now + LOCK));
        if now >= entry.1 {
            *entry = (0, now + LOCK);
        }
        if entry.0 < 21 {
            entry.0 += 1;
            entry.1 = now + LOCK;
        }
        delay(entry.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    #[ignore = "requires isolated MongoDB via PORTHUB_TEST_MONGO_URI"]
    async fn counts_failures_atomically_and_unlocks_after_expiry() -> anyhow::Result<()> {
        let db = mongodb::Client::with_uri_str(std::env::var("PORTHUB_TEST_MONGO_URI")?)
            .await?
            .database(&format!("audit_{}", ObjectId::new()));
        let app = App::new(Default::default(), db.clone());
        let id = ObjectId::new();
        let user = doc! {"_id":id,"password":"fixture"};
        app.collection("users").insert_one(&user).await?;
        let results = futures_util::future::join_all((0..21).map(|_| failed(&app, &user))).await;
        assert!(results.into_iter().all(|r| r.is_ok()));
        let users = app.collection("users");
        let get = || users.find_one(doc! {"_id":id});
        assert_eq!(get().await?.unwrap().get_i32("failed_attempts")?, 21);
        assert!(finish(&app, &user).await.is_err());
        app.collection("users")
            .update_one(
                doc! {"_id":id},
                doc! {"$set":{"soft_lock_until":DateTime::from_millis(1)}},
            )
            .await?;
        assert!(failed(&app, &user)
            .await
            .map_err(|_| anyhow::anyhow!("reset failed"))?
            .is_zero());
        assert!(finish(&app, &user).await.is_ok());
        assert!(!get().await?.unwrap().contains_key("failed_attempts"));
        db.drop().await?;
        Ok(())
    }
}
