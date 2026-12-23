use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::Path,
    sync::LazyLock,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use fernet::Fernet;
use futures_util::TryStreamExt;
use mongodb::{
    bson::{doc, oid::ObjectId, Bson, DateTime, Document},
    error::{ErrorKind, WriteFailure},
    options::IndexOptions,
    Collection, Database, IndexModel,
};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::{
    config::{cleaned, Gateway, Private},
    Error, Result,
};

pub fn stamp() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

pub fn id() -> String {
    hex::encode(random::<12>())
}
pub fn digest(text: &str) -> String {
    hex::encode(Sha256::digest(text))
}

pub struct Store {
    pub(crate) gateways: Collection<GatewayRecord>,
    pub(crate) groups: Collection<Group>,
    pub(crate) usage: Collection<Usage>,
    pub(crate) metadata: Collection<Document>,
    cipher: Fernet,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct Scope {
    pub aliases: Vec<String>,
    pub local_only: bool,
    pub rpm: usize,
    pub concurrency: usize,
}

pub struct Credential {
    pub id: String,
    pub scope: Scope,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct KeyRecord {
    pub id: String,
    pub name: String,
    pub prefix: String,
    pub digest: String,
    pub scope: Scope,
    pub expires: Option<i64>,
    pub revoked: Option<i64>,
    pub sealed: Option<String>,
}

impl KeyRecord {
    pub fn describe(&self) -> Value {
        json!({"id": self.id, "name": self.name, "prefix": self.prefix, "expires": self.expires,
            "revoked": self.revoked, "revealable": i64::from(self.sealed.is_some()),
            "aliases": self.scope.aliases, "local_only": self.scope.local_only, "rpm": self.scope.rpm,
            "concurrency": self.scope.concurrency})
    }

    fn is_active(&self, now: i64) -> bool {
        self.revoked.is_none() && self.expires.is_none_or(|expiry| expiry > now)
    }
}

#[derive(Deserialize, Serialize)]
pub struct ProviderCredential {
    pub provider: String,
    pub sealed: String,
}

#[derive(Deserialize, Serialize)]
pub struct GatewayRecord {
    #[serde(rename = "_id")]
    pub id: String,
    pub owner: String,
    pub site: String,
    pub slug: String,
    pub created: ObjectId,
    pub config: Gateway,
    pub revision: i64,
    pub version: i64,
    pub credentials: Vec<ProviderCredential>,
    pub keys: Vec<KeyRecord>,
}

impl GatewayRecord {
    pub fn authenticate(&self, raw: &str) -> Option<Credential> {
        let fingerprint = digest(raw);
        let now = stamp();
        self.keys
            .iter()
            .find(|key| key.digest == fingerprint && key.is_active(now))
            .map(|key| Credential {
                id: key.id.clone(),
                scope: key.scope.clone(),
            })
    }

    pub fn keys(&self) -> Vec<Value> {
        self.keys.iter().rev().map(KeyRecord::describe).collect()
    }
}

#[derive(Deserialize, Serialize)]
pub struct Group {
    #[serde(rename = "_id")]
    pub id: String,
    pub owner: String,
    pub name: String,
    pub name_fold: String,
    pub members: Vec<String>,
}

#[derive(Deserialize, Serialize)]
pub struct Usage {
    #[serde(rename = "_id")]
    pub sequence: ObjectId,
    pub id: String,
    pub gateway: String,
    pub stamp: i64,
    pub recorded: DateTime,
    pub key_id: Option<String>,
    pub alias: Option<String>,
    pub provider: Option<String>,
    pub status: Option<i32>,
    pub ms: Option<i64>,
    pub ttft: Option<i64>,
    pub input: Option<i64>,
    pub output: Option<i64>,
    pub cached: Option<i64>,
    pub style: Option<String>,
    pub skills: Option<String>,
    pub injected_bytes: Option<i64>,
    pub reason: Option<String>,
    pub cost: Option<f64>,
}

impl Usage {
    pub fn describe(self) -> Result<Value> {
        let mut value = serde_json::to_value(self)?;
        let fields = value.as_object_mut().unwrap();
        fields.remove("_id");
        fields.remove("recorded");
        Ok(value)
    }
}

pub fn site_of(owner: &str) -> &str {
    owner.rsplit_once(':').map_or("", |(site, _)| site)
}

pub fn legacy_sequence(value: i64) -> ObjectId {
    let mut bytes = [0; 12];
    bytes[4..].copy_from_slice(&(value.max(0) as u64).to_be_bytes());
    ObjectId::from_bytes(bytes)
}

impl Store {
    pub async fn open(db: &Database, state: &Path) -> anyhow::Result<Self> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(state)?;
        let metadata = db.collection("inference_metadata");
        let key = state.join("provider.key");
        if !key.exists() {
            anyhow::ensure!(
                !state.join("gateways.db").exists()
                    && db
                        .collection::<Document>("inference_gateways")
                        .estimated_document_count()
                        .await?
                        == 0,
                "The inference encryption key is missing from the state volume"
            );
            match OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&key)
            {
                Ok(mut file) => {
                    file.write_all(Fernet::generate_key().as_bytes())?;
                    file.sync_all()?;
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(err.into()),
            }
        }
        let cipher = Fernet::new(fs::read_to_string(key)?.trim())
            .ok_or_else(|| anyhow::anyhow!("Invalid provider encryption key"))?;
        let store = Self {
            gateways: db.collection("inference_gateways"),
            groups: db.collection("inference_groups"),
            usage: db.collection("inference_usage"),
            metadata,
            cipher,
        };
        store
            .gateways
            .create_indexes([
                index(doc! {"site":1,"slug":1}, true),
                index(doc! {"owner":1,"created":1}, false),
            ])
            .await?;
        store
            .groups
            .create_index(index(doc! {"owner":1,"name_fold":1}, true))
            .await?;
        store
            .usage
            .create_index(index(doc! {"gateway":1,"stamp":-1,"_id":-1}, false))
            .await?;
        crate::migration::import(&store, state.join("gateways.db")).await?;
        store
            .usage
            .create_index(
                IndexModel::builder()
                    .keys(doc! {"recorded":1})
                    .options(
                        IndexOptions::builder()
                            .expire_after(Duration::from_secs(30 * 86400))
                            .build(),
                    )
                    .build(),
            )
            .await?;
        Ok(store)
    }

    pub async fn gateway(&self, gid: &str, owner: Option<&str>) -> Result<GatewayRecord> {
        let mut filter = doc! {"_id":gid};
        if let Some(owner) = owner {
            filter.insert("owner", owner);
        }
        self.gateways
            .find_one(filter)
            .await?
            .ok_or_else(Error::missing)
    }

    pub async fn by_slug(&self, site: &str, slug: &str) -> Result<Option<GatewayRecord>> {
        Ok(self
            .gateways
            .find_one(doc! {"site":site,"slug":slug})
            .await?)
    }

    pub async fn list(&self, owner: &str) -> Result<Vec<GatewayRecord>> {
        Ok(self
            .gateways
            .find(doc! {"owner":owner})
            .sort(doc! {"created":1})
            .await?
            .try_collect()
            .await?)
    }

    pub async fn ids(&self, owner: &str) -> Result<Vec<String>> {
        let ids = self
            .gateways
            .clone_with_type::<Document>()
            .find(doc! {"owner":owner})
            .projection(doc! {"_id":1})
            .await?
            .try_collect::<Vec<_>>()
            .await?;
        Ok(ids
            .into_iter()
            .filter_map(|record| record.get_str("_id").ok().map(str::to_owned))
            .collect())
    }

    async fn replace(&self, record: &mut GatewayRecord) -> Result<()> {
        let filter = doc! {"_id":&record.id,"owner":&record.owner,"version":record.version};
        record.version += 1;
        if self
            .gateways
            .replace_one(filter, &*record)
            .await?
            .matched_count
            != 1
        {
            return Err(Error::bad("This gateway changed. Reload before saving."));
        }
        Ok(())
    }

    pub async fn save(
        &self,
        owner: &str,
        gid: Option<&str>,
        raw: Value,
        private: Option<&Private>,
    ) -> Result<GatewayRecord> {
        let mut config: Gateway = serde_json::from_value(raw.clone())
            .map_err(|_| Error::bad("Invalid gateway configuration"))?;
        config.validate(owner, private).await?;
        let mut record = if let Some(gid) = gid {
            let mut record = self.gateway(gid, Some(owner)).await?;
            if raw["revision"].as_i64() != Some(record.revision) {
                return Err(Error::bad("This gateway changed. Reload before saving."));
            }
            if raw.get("public").is_none() {
                config.public = record.config.public;
            }
            for old in &record.config.providers {
                if old.peer_machine.is_some()
                    && config.providers.iter().any(|new| {
                        new.id == old.id
                            && new.url == old.url
                            && new.peer_machine != old.peer_machine
                    })
                {
                    return Err(Error::bad(
                        "Private address now identifies another machine. Add a new provider.",
                    ));
                }
            }
            record.credentials.retain(|credential| {
                record
                    .config
                    .providers
                    .iter()
                    .find(|provider| provider.id == credential.provider)
                    .is_some_and(|old| {
                        config
                            .providers
                            .iter()
                            .any(|new| new.id == old.id && new.url == old.url)
                    })
            });
            record.config = config;
            record.revision += 1;
            record
        } else {
            GatewayRecord {
                id: id(),
                owner: owner.into(),
                site: site_of(owner).into(),
                slug: slug_stem(&config.name),
                created: ObjectId::new(),
                config,
                revision: 1,
                version: 1,
                credentials: Vec::new(),
                keys: Vec::new(),
            }
        };
        for p in &record.config.providers {
            if p.clear_credential || p.credential.as_ref().is_some_and(|key| !key.is_empty()) {
                record
                    .credentials
                    .retain(|credential| credential.provider != p.id);
                if let Some(key) = p.credential.as_ref().filter(|key| !key.is_empty()) {
                    record.credentials.push(ProviderCredential {
                        provider: p.id.clone(),
                        sealed: self.cipher.encrypt(key.as_bytes()),
                    });
                }
            }
        }
        for p in &mut record.config.providers {
            p.credential = None;
            p.clear_credential = false;
        }
        if gid.is_some() {
            self.replace(&mut record).await?;
        } else {
            let stem = record.slug.clone();
            for suffix in 2.. {
                match self.gateways.insert_one(&record).await {
                    Ok(_) => break,
                    Err(error) if duplicate(&error) => record.slug = format!("{stem}-{suffix}"),
                    Err(error) => return Err(error.into()),
                }
            }
        }
        Ok(record)
    }

    pub async fn delete(&self, owner: &str, gid: &str) -> Result<()> {
        if self
            .gateways
            .delete_one(doc! {"_id":gid,"owner":owner})
            .await?
            .deleted_count
            == 0
        {
            return Err(Error::missing());
        }
        self.groups
            .update_many(
                doc! {"owner":owner,"members":gid},
                doc! {"$pull":{"members":gid}},
            )
            .await?;
        self.usage.delete_many(doc! {"gateway":gid}).await?;
        Ok(())
    }

    pub async fn issue(
        &self,
        mut record: GatewayRecord,
        raw: &Value,
        replace: Option<&str>,
    ) -> Result<String> {
        let name = cleaned(raw["name"].as_str().unwrap_or_default(), "key label", 80)?;
        let aliases = raw["aliases"]
            .as_array()
            .filter(|aliases| !aliases.is_empty())
            .ok_or_else(|| Error::bad("Select at least one configured alias"))?;
        let mut selected = Vec::new();
        for alias in aliases {
            let alias = alias
                .as_str()
                .filter(|alias| {
                    record
                        .config
                        .routes
                        .iter()
                        .any(|route| route.alias == *alias)
                })
                .ok_or_else(|| Error::bad("Select at least one configured alias"))?;
            if !selected.iter().any(|existing| existing == alias) {
                selected.push(alias.to_owned());
            }
        }
        let scope = Scope {
            aliases: selected,
            local_only: raw["local_only"].as_bool().unwrap_or(false),
            rpm: integer(raw, "rpm", 60, 1, 10000)? as usize,
            concurrency: integer(raw, "concurrency", 4, 1, 256)? as usize,
        };
        let expires = if raw["expires"].is_null() {
            None
        } else {
            Some(integer(raw, "expires", 0, stamp() + 1, 253402300799)?)
        };
        if let Some(old) = replace {
            let key = record
                .keys
                .iter_mut()
                .find(|key| key.id == old && key.revoked.is_none())
                .ok_or_else(Error::missing)?;
            key.revoked = Some(stamp());
            key.sealed = None;
        }
        let secret = format!("phg_{}", URL_SAFE_NO_PAD.encode(random::<32>()));
        record.keys.push(KeyRecord {
            id: id(),
            name,
            prefix: secret[..11].into(),
            digest: digest(&secret),
            scope,
            expires,
            revoked: None,
            sealed: Some(self.cipher.encrypt(secret.as_bytes())),
        });
        self.replace(&mut record).await?;
        Ok(secret)
    }

    pub async fn revoke(&self, mut record: GatewayRecord, kid: &str) -> Result<()> {
        let key = record
            .keys
            .iter_mut()
            .find(|key| key.id == kid && key.revoked.is_none())
            .ok_or_else(Error::missing)?;
        key.revoked = Some(stamp());
        key.sealed = None;
        self.replace(&mut record).await
    }

    pub async fn delete_key(&self, mut record: GatewayRecord, kid: &str) -> Result<()> {
        let count = record.keys.len();
        record
            .keys
            .retain(|key| key.id != kid || key.revoked.is_none());
        if count == record.keys.len() {
            return Err(Error::missing());
        }
        self.replace(&mut record).await
    }

    pub fn secret(&self, record: &GatewayRecord, kind: &str, id: &str) -> Result<Option<String>> {
        let sealed = match kind {
            "providers" => record
                .credentials
                .iter()
                .find(|entry| entry.provider == id)
                .map(|entry| entry.sealed.as_str()),
            "keys" => record
                .keys
                .iter()
                .find(|key| key.id == id && key.is_active(stamp()))
                .and_then(|key| key.sealed.as_deref()),
            _ => return Err(Error::missing()),
        };
        sealed
            .map(|sealed| {
                let raw = self
                    .cipher
                    .decrypt(sealed)
                    .map_err(|_| anyhow::anyhow!("Could not open saved credential"))?;
                Ok(String::from_utf8(raw).map_err(anyhow::Error::from)?)
            })
            .transpose()
    }

    pub async fn group_list(&self, owner: &str, gateways: &[GatewayRecord]) -> Result<Vec<Value>> {
        let records = self
            .groups
            .find(doc! {"owner":owner})
            .sort(doc! {"name":1,"_id":1})
            .await?
            .try_collect::<Vec<_>>()
            .await?;
        Ok(records
            .into_iter()
            .map(|group| {
                let mut members = group.members;
                members.retain(|member| gateways.iter().any(|gateway| gateway.id == *member));
                members.sort_unstable();
                json!({"id":group.id,"name":group.name,"members":members})
            })
            .collect())
    }

    pub async fn save_group(&self, owner: &str, gid: Option<&str>, name: &str) -> Result<Value> {
        let name = cleaned(name, "group name", 80)?;
        let name_fold = name.to_ascii_lowercase();
        let gid = if let Some(gid) = gid {
            let filter = doc! {"_id":gid,"owner":owner};
            match self
                .groups
                .update_one(filter, doc! {"$set":{"name":&name,"name_fold":&name_fold}})
                .await
            {
                Ok(result) if result.matched_count == 1 => gid.to_owned(),
                Ok(_) => return Err(Error::missing()),
                Err(error) => return Err(group_error(error)),
            }
        } else {
            let group = Group {
                id: id(),
                owner: owner.into(),
                name: name.clone(),
                name_fold,
                members: Vec::new(),
            };
            self.groups.insert_one(&group).await.map_err(group_error)?;
            group.id
        };
        Ok(json!({"id":gid,"name":name}))
    }

    pub async fn delete_group(&self, owner: &str, gid: &str) -> Result<()> {
        if self
            .groups
            .delete_one(doc! {"_id":gid,"owner":owner})
            .await?
            .deleted_count
            != 1
        {
            return Err(Error::missing());
        }
        Ok(())
    }

    pub async fn group_member(
        &self,
        owner: &str,
        gid: &str,
        member: &str,
        add: bool,
    ) -> Result<()> {
        self.gateway(member, Some(owner)).await?;
        let update = if add { "$addToSet" } else { "$pull" };
        if self
            .groups
            .update_one(
                doc! {"_id":gid,"owner":owner},
                doc! {update:{"members":member}},
            )
            .await?
            .matched_count
            != 1
        {
            return Err(Error::missing());
        }
        Ok(())
    }

    pub async fn record_usage(&self, record: Usage) -> Result<()> {
        if self
            .gateways
            .count_documents(doc! {"_id":&record.gateway})
            .limit(1)
            .await?
            != 0
        {
            self.usage.insert_one(&record).await?;
        }
        Ok(())
    }

    pub async fn usage_count(&self, gid: &str, since: i64) -> Result<u64> {
        Ok(self
            .usage
            .count_documents(doc! {"gateway":gid,"stamp":{"$gte":since}})
            .await?)
    }

    pub async fn usage_report(
        &self,
        gid: &str,
        query: &std::collections::HashMap<String, String>,
    ) -> Result<Value> {
        let number = |key: &str, default: i64| -> Result<i64> {
            query
                .get(key)
                .map(|value| {
                    value
                        .parse::<i64>()
                        .map_err(|_| Error::bad(format!("Invalid {key}")))
                })
                .unwrap_or(Ok(default))
        };
        let hours = number("hours", 24)?.clamp(1, 720);
        let size = number("page_size", 100)?.clamp(1, 100);
        let snapshot = match query.get("snapshot").filter(|value| !value.is_empty()) {
            Some(value) if value.len() == 24 => {
                ObjectId::parse_str(value).map_err(|_| Error::bad("Invalid snapshot"))?
            }
            Some(value) => {
                legacy_sequence(value.parse().map_err(|_| Error::bad("Invalid snapshot"))?)
            }
            None => ObjectId::new(),
        };
        let mut filter =
            doc! {"gateway":gid,"stamp":{"$gte":stamp() - 3600*hours},"_id":{"$lte":snapshot}};
        for field in ["alias", "key_id", "provider"] {
            if let Some(value) = query.get(field).filter(|value| !value.is_empty()) {
                filter.insert(field, value);
            }
        }
        match query.get("outcome").map(String::as_str) {
            Some("success") => {
                filter.insert("status", doc! {"$gte":200,"$lte":399});
            }
            Some("error") => {
                filter.insert("status", doc! {"$gte":400});
            }
            _ => {}
        }
        let totals = self.usage.aggregate([
            doc!{"$match":filter.clone()},
            doc!{"$group":{
                "_id":Bson::Null,"requests":{"$sum":1},"errors":{"$sum":{"$cond":[{"$gte":["$status",400]},1,0]}},
                "input":{"$sum":"$input"},"has_input":{"$sum":{"$cond":[{"$isNumber":"$input"},1,0]}},
                "output":{"$sum":"$output"},"has_output":{"$sum":{"$cond":[{"$isNumber":"$output"},1,0]}},
                "cached":{"$sum":"$cached"},"has_cached":{"$sum":{"$cond":[{"$isNumber":"$cached"},1,0]}},
                "ttft":{"$avg":"$ttft"},"cost":{"$sum":"$cost"},"has_cost":{"$sum":{"$cond":[{"$isNumber":"$cost"},1,0]}},
            }},
        ]).await?.try_next().await?;
        let field = |key: &str| {
            totals
                .as_ref()
                .and_then(|doc| doc.get(key))
                .cloned()
                .unwrap_or(Bson::Null)
        };
        let total_num = |key: &str| match field(key) {
            Bson::Int32(value) => i64::from(value),
            Bson::Int64(value) => value,
            _ => 0,
        };
        let nullable = |key: &str, counter: &str| {
            if total_num(counter) == 0 {
                Bson::Null
            } else {
                field(key)
            }
        };
        let count = total_num("requests");
        let pages = ((count + size - 1) / size).max(1);
        let page = number("page", 1)?.clamp(1, pages);
        let requests = self
            .usage
            .find(filter)
            .sort(doc! {"stamp":-1,"_id":-1})
            .skip(((page - 1) * size) as u64)
            .limit(size)
            .await?
            .try_collect::<Vec<_>>()
            .await?
            .into_iter()
            .map(Usage::describe)
            .collect::<Result<Vec<_>>>()?;
        Ok(
            json!({"totals":{"requests":count,"errors":total_num("errors"),
            "input":nullable("input","has_input"),"output":nullable("output","has_output"),
            "cached":nullable("cached","has_cached"),"ttft":field("ttft"),"cost":nullable("cost","has_cost")},
            "pagination":{"page":page,"pages":pages,"snapshot":snapshot.to_hex()},"requests":requests}),
        )
    }
}

fn index(keys: Document, unique: bool) -> IndexModel {
    IndexModel::builder()
        .keys(keys)
        .options(IndexOptions::builder().unique(unique).build())
        .build()
}

pub(crate) fn duplicate(error: &mongodb::error::Error) -> bool {
    matches!(error.kind.as_ref(), ErrorKind::Write(WriteFailure::WriteError(error)) if error.code == 11000)
}

fn group_error(error: mongodb::error::Error) -> Error {
    if duplicate(&error) {
        Error::bad("A gateway group already has this name")
    } else {
        error.into()
    }
}

fn slug_stem(name: &str) -> String {
    static NON_SLUG: LazyLock<regex::Regex> =
        LazyLock::new(|| regex::Regex::new("[^a-z0-9]+").unwrap());
    let lower = name.to_lowercase();
    let stem = NON_SLUG.replace_all(&lower, "-");
    let stem = stem.trim_matches('-');
    let stem = stem
        .strip_suffix("-inference")
        .or_else(|| stem.strip_suffix("-gateway"))
        .unwrap_or(stem);
    match stem {
        "" => "gateway".into(),
        "g" | "admin" | "reveal" => format!("{stem}-gateway"),
        _ => stem.into(),
    }
}

fn integer(value: &Value, field: &str, default: i64, min: i64, max: i64) -> Result<i64> {
    value
        .get(field)
        .map(|value| {
            value
                .as_i64()
                .filter(|value| (min..=max).contains(value))
                .ok_or_else(|| Error::bad(format!("{field} must be between {min} and {max}")))
        })
        .unwrap_or(Ok(default))
}
