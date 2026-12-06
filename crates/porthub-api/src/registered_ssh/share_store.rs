//! Private, encrypted recovery records. Redis never stores plaintext capabilities,
//! passwords, login cookies or browser resume tokens. Both indexes expire together.
use super::*;
use redis::AsyncCommands;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use serde::{Deserialize, Serialize};
use tokio::sync::OnceCell;
use zeroize::Zeroizing;

pub(in super::super) struct Store {
    url: Option<String>,
    connection: OnceCell<redis::aio::ConnectionManager>,
}
impl Default for Store {
    fn default() -> Self {
        Self {
            url: std::env::var("PORTHUB_TERMINAL_REDIS_URL")
                .ok()
                .filter(|s| !s.is_empty()),
            connection: OnceCell::new(),
        }
    }
}
#[derive(Serialize, Deserialize)]
pub(in super::super) struct Record {
    pub token: String,
    pub session: String,
    pub owner: ObjectId,
    pub profile: ObjectId,
    pub workspace: String,
    pub scope: vault::Scope,
    pub login: String,
    pub permission: String,
    #[serde(default)]
    pub allow_sudo: bool,
    pub password_hash: Option<String>,
    pub password: Option<String>,
    pub resumes: VecDeque<String>,
    pub expires_at: Option<i64>,
    pub cols: u16,
    pub rows: u16,
}
impl Record {
    pub fn capture(s: &Session, g: &Share) -> Self {
        let (cols, rows) = *s.dimensions.borrow();
        Self {
            token: g.token.clone(),
            session: s.id.to_string(),
            owner: s.owner,
            profile: s.profile,
            workspace: s.workspace.to_string(),
            scope: s.scope.clone(),
            login: s.login_token.clone(),
            permission: g.permission.clone(),
            allow_sudo: g.sudo_enabled(),
            password_hash: g.password_hash.clone(),
            password: g.owner_password.clone(),
            resumes: g.browser_sessions.lock().unwrap().clone(),
            expires_at: g.expiry(),
            cols,
            rows,
        }
    }
    fn session_key(&self) -> String {
        format!(
            "porthub:terminal-share:v1:session:{}:{}",
            self.owner, self.session
        )
    }
    fn workspace_key(&self) -> String {
        workspace_key(self.owner, self.profile, &self.workspace)
    }
}
fn workspace_key(owner: ObjectId, profile: ObjectId, workspace: &str) -> String {
    format!("porthub:terminal-share:v1:workspace:{owner}:{profile}:{workspace}")
}
fn record_key(token: &str) -> String {
    format!(
        "porthub:terminal-share:v1:grant:{:x}",
        Sha256::digest(token.as_bytes())
    )
}
impl Store {
    async fn connection(&self) -> ApiResult<Option<redis::aio::ConnectionManager>> {
        let Some(url) = &self.url else {
            return Ok(None);
        };
        let connection = self
            .connection
            .get_or_try_init(|| async {
                let client = redis::Client::open(url.as_str()).map_err(|_| unavailable())?;
                tokio::time::timeout(Duration::from_secs(5), client.get_connection_manager())
                    .await
                    .map_err(|_| unavailable())?
                    .map_err(|_| unavailable())
            })
            .await?;
        Ok(Some(connection.clone()))
    }
    async fn key(app: &App) -> ApiResult<LessSafeKey> {
        let raw = app
            .forward_keys()
            .await
            .map_err(|_| unavailable())?
            .terminal_share_key()
            .map_err(|_| unavailable())?;
        Ok(LessSafeKey::new(
            UnboundKey::new(&AES_256_GCM, raw.as_ref()).map_err(|_| unavailable())?,
        ))
    }
    async fn encode(app: &App, record: &Record, context: &str) -> ApiResult<Vec<u8>> {
        let key = Self::key(app).await?;
        let mut nonce = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let mut data = Zeroizing::new(serde_json::to_vec(record).map_err(|_| unavailable())?);
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(context),
            &mut *data,
        )
        .map_err(|_| unavailable())?;
        Ok([nonce.as_slice(), data.as_slice()].concat())
    }
    async fn decode(app: &App, data: Vec<u8>, context: &str) -> ApiResult<Record> {
        if data.len() < 28 {
            return Err(unavailable());
        }
        let key = Self::key(app).await?;
        let mut plain = Zeroizing::new(data[12..].to_vec());
        let plain = key
            .open_in_place(
                Nonce::try_assume_unique_for_key(&data[..12]).map_err(|_| unavailable())?,
                Aad::from(context),
                &mut plain,
            )
            .map_err(|_| unavailable())?;
        let record: Record = serde_json::from_slice(plain).map_err(|_| unavailable())?;
        if record_key(&record.token) != context {
            return Err(unavailable());
        }
        Ok(record)
    }
    pub async fn save(&self, app: &App, record: &Record) -> ApiResult<()> {
        let Some(mut connection) = self.connection().await? else {
            return Ok(());
        };
        let key = record_key(&record.token);
        let data = Self::encode(app, record, &key).await?;
        if record
            .expires_at
            .is_some_and(|at| at <= chrono::Utc::now().timestamp_millis())
        {
            return Err(invalid());
        }
        let mut pipe = redis::pipe();
        pipe.atomic();
        pipe.cmd("SET").arg(&key).arg(data).ignore();
        pipe.cmd("SET")
            .arg(record.workspace_key())
            .arg(&key)
            .ignore();
        pipe.cmd("SET").arg(record.session_key()).arg(&key).ignore();
        if let Some(deadline) = record.expires_at {
            for entry in [&key, &record.workspace_key(), &record.session_key()] {
                pipe.cmd("PEXPIREAT").arg(entry).arg(deadline).ignore();
            }
        }
        tokio::time::timeout(
            Duration::from_secs(5),
            pipe.query_async::<()>(&mut connection),
        )
        .await
        .map_err(|_| unavailable())?
        .map_err(|_| unavailable())
    }
    pub async fn remove(&self, record: &Record) -> ApiResult<()> {
        let Some(mut connection) = self.connection().await? else {
            return Ok(());
        };
        // An old connection finishing must not remove a replacement grant's index.
        let script = redis::Script::new("if redis.call('GET',KEYS[2]) == KEYS[1] then redis.call('DEL',KEYS[2]) end; if redis.call('GET',KEYS[3]) == KEYS[1] then redis.call('DEL',KEYS[3]) end; return redis.call('DEL',KEYS[1])");
        tokio::time::timeout(
            Duration::from_secs(5),
            script
                .key(record_key(&record.token))
                .key(record.workspace_key())
                .key(record.session_key())
                .invoke_async::<i64>(&mut connection),
        )
        .await
        .map_err(|_| unavailable())?
        .map_err(|_| unavailable())?;
        Ok(())
    }
    async fn get_key(&self, app: &App, key: &str) -> ApiResult<Option<Record>> {
        let Some(mut connection) = self.connection().await? else {
            return Ok(None);
        };
        let data: Option<Vec<u8>> =
            tokio::time::timeout(Duration::from_secs(5), connection.get(key))
                .await
                .map_err(|_| unavailable())?
                .map_err(|_| unavailable())?;
        match data {
            Some(data) => Ok(Some(Self::decode(app, data, key).await?)),
            None => Ok(None),
        }
    }
    pub async fn get(&self, app: &App, token: &str) -> ApiResult<Option<Record>> {
        self.get_key(app, &record_key(token)).await
    }
    pub async fn session(&self, app: &App, owner: ObjectId, id: Uuid) -> ApiResult<Option<Record>> {
        let Some(mut connection) = self.connection().await? else {
            return Ok(None);
        };
        let key: Option<String> = tokio::time::timeout(
            Duration::from_secs(5),
            connection.get(format!("porthub:terminal-share:v1:session:{owner}:{id}")),
        )
        .await
        .map_err(|_| unavailable())?
        .map_err(|_| unavailable())?;
        let record = match key {
            Some(key) => self.get_key(app, &key).await?,
            None => None,
        };
        if record
            .as_ref()
            .is_some_and(|r| r.owner != owner || r.session != id.to_string())
        {
            return Err(unavailable());
        }
        Ok(record)
    }
    pub async fn sweep(&self, app: &App) -> ApiResult<()> {
        let Some(mut connection) = self.connection().await? else {
            return Ok(());
        };
        let mut cursor = 0u64;
        loop {
            let (next, keys): (u64, Vec<String>) = redis::cmd("SCAN")
                .arg(cursor)
                .arg("MATCH")
                .arg("porthub:terminal-share:v1:grant:*")
                .arg("COUNT")
                .arg(64)
                .query_async(&mut connection)
                .await
                .map_err(|_| unavailable())?;
            for key in keys {
                let _write = app.registered_shells.share_write.lock().await;
                if let Some(record) = self.get_key(app, &key).await? {
                    if !valid_record(app, &record).await? {
                        self.remove(&record).await?;
                    }
                }
            }
            cursor = next;
            if cursor == 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
        Ok(())
    }
    pub async fn workspace(
        &self,
        app: &App,
        owner: ObjectId,
        profile: ObjectId,
        workspace: Uuid,
    ) -> ApiResult<Option<Record>> {
        let Some(mut connection) = self.connection().await? else {
            return Ok(None);
        };
        let key: Option<String> = tokio::time::timeout(
            Duration::from_secs(5),
            connection.get(workspace_key(owner, profile, &workspace.to_string())),
        )
        .await
        .map_err(|_| unavailable())?
        .map_err(|_| unavailable())?;
        let record = match key {
            Some(key) => self.get_key(app, &key).await?,
            None => None,
        };
        if record.as_ref().is_some_and(|r| {
            r.owner != owner || r.profile != profile || r.workspace != workspace.to_string()
        }) {
            return Err(unavailable());
        }
        Ok(record)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    #[ignore = "requires isolated Redis"]
    async fn encrypted_records_survive_reconnect_expire_and_revoke() {
        let url = std::env::var("PORTHUB_TERMINAL_REDIS_URL").unwrap();
        let make_store = || Store {
            url: Some(url.clone()),
            connection: OnceCell::new(),
        };
        let directory = tempfile::tempdir().unwrap();
        let db = mongodb::Client::with_uri_str("mongodb://127.0.0.1:27287")
            .await
            .ok()
            .unwrap()
            .database("unused");
        let app = App::new(crate::config::Config::default(), db);
        app.forward_keys
            .set(porthub_forward_ssh::Master::open(&directory.path().join("master")).unwrap())
            .ok()
            .unwrap();
        let mut record = Record {
            token: secret(),
            session: Uuid::new_v4().to_string(),
            owner: ObjectId::new(),
            profile: ObjectId::new(),
            workspace: Uuid::new_v4().to_string(),
            scope: vault::Scope {
                profiles: vec![],
                machines: vec![],
                virtual_hosts: vec![],
            },
            login: "private-cookie".into(),
            permission: "read".into(),
            allow_sudo: false,
            password_hash: Some("hash".into()),
            password: Some("private-password".into()),
            resumes: VecDeque::from([secret()]),
            expires_at: None,
            cols: 120,
            rows: 45,
        };
        let first = make_store();
        first.save(&app, &record).await.ok().unwrap();
        let raw: Vec<u8> = first
            .connection()
            .await
            .ok()
            .unwrap()
            .unwrap()
            .get(record_key(&record.token))
            .await
            .ok()
            .unwrap();
        assert!(!raw
            .windows(record.token.len())
            .any(|w| w == record.token.as_bytes()));
        assert!(!String::from_utf8_lossy(&raw).contains("private-password"));
        assert!(Store::decode(&app, raw, "another-record").await.is_err());
        drop(first);
        if let Ok(container) = std::env::var("PORTHUB_TEST_REDIS_CONTAINER") {
            assert!(container.starts_with("ph-share-test-"));
            assert!(std::process::Command::new("docker").args(["restart", &container]).output().unwrap().status.success());
        }
        let second = make_store();
        let recovered = second.get(&app, &record.token).await.ok().unwrap().unwrap();
        assert_eq!(recovered.resumes, record.resumes);
        assert_eq!(recovered.password, record.password);
        assert_eq!(recovered.permission, "read");
        let workspace = Uuid::parse_str(&record.workspace).unwrap();
        assert!(second
            .workspace(&app, record.owner, record.profile, workspace)
            .await
            .ok()
            .unwrap()
            .is_some());
        record.expires_at = Some(chrono::Utc::now().timestamp_millis() + 200);
        second.save(&app, &record).await.ok().unwrap();
        tokio::time::sleep(Duration::from_millis(350)).await;
        assert!(second
            .get(&app, &record.token)
            .await
            .ok()
            .unwrap()
            .is_none());
        assert!(second
            .workspace(&app, record.owner, record.profile, workspace)
            .await
            .ok()
            .unwrap()
            .is_none());
        record.expires_at = None;
        second.save(&app, &record).await.ok().unwrap();
        second.remove(&record).await.ok().unwrap();
        assert!(second
            .get(&app, &record.token)
            .await
            .ok()
            .unwrap()
            .is_none());
        assert!(second
            .session(
                &app,
                record.owner,
                Uuid::parse_str(&record.session).unwrap()
            )
            .await
            .ok()
            .unwrap()
            .is_none());
    }
}
