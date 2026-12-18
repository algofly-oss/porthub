use super::*;
use mongodb::bson::{spec::BinarySubtype, Binary};
use rand::{rngs::OsRng, RngCore};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};
pub(super) const COLLECTION: &str = "registered_ssh_credentials";
#[derive(Serialize, Deserialize, Default, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Credential {
    pub username: String,
    pub port: u16,
    pub method: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub private_key: String,
    #[serde(default)]
    pub passphrase: String,
    #[serde(default)]
    pub certificate: String,
}
impl Credential {
    fn validate(&self) -> ApiResult<()> {
        let invalid = || {
            ApiError::bad_request("Invalid SSH credentials for the selected authentication method.")
        };
        if self.port == 0
            || self.username.is_empty()
            || self.username.len() > 255
            || self.username.chars().any(char::is_control)
            || self.password.len() > 16 * 1024
            || self.private_key.len() > 96 * 1024
            || self.passphrase.len() > 16 * 1024
            || self.certificate.len() > 64 * 1024
        {
            return Err(invalid());
        }
        match self.method.as_str() {
            "password"
                if !self.password.is_empty()
                    && self.private_key.is_empty()
                    && self.passphrase.is_empty()
                    && self.certificate.is_empty() =>
            {
                Ok(())
            }
            "key" | "certificate" if self.password.is_empty() && !self.private_key.is_empty() => {
                let key = russh::keys::decode_secret_key(
                    &self.private_key,
                    (!self.passphrase.is_empty()).then_some(self.passphrase.as_str()),
                )
                .map_err(|_| invalid())?;
                if self.method == "certificate" {
                    let cert = russh::keys::Certificate::from_openssh(self.certificate.trim())
                        .map_err(|_| invalid())?;
                    if cert.public_key() != key.public_key().key_data()
                        || cert.cert_type() != russh::keys::ssh_key::certificate::CertType::User
                    {
                        return Err(invalid());
                    }
                } else if !self.certificate.is_empty() {
                    return Err(invalid());
                }
                Ok(())
            }
            _ => Err(invalid()),
        }
    }
}
pub(super) fn key(raw: &[u8]) -> ApiResult<LessSafeKey> {
    UnboundKey::new(&AES_256_GCM, raw)
        .map(LessSafeKey::new)
        .map_err(|_| unavailable())
}
fn aad(owner: ObjectId, id: ObjectId) -> String {
    format!("porthub:registered-ssh:v1:{owner}:{id}")
}
async fn encryption_key(app: &App, owner: ObjectId, id: ObjectId) -> ApiResult<LessSafeKey> {
    let k = app
        .forward_keys()
        .await
        .map_err(|_| unavailable())?
        .terminal_vault_key(&owner.to_hex(), &id.to_hex())
        .map_err(|_| unavailable())?;
    key(k.as_ref())
}
pub(super) fn seal(key: &LessSafeKey, context: &str, c: &Credential) -> ApiResult<Vec<u8>> {
    let mut nonce = [0; 12];
    OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| unavailable())?;
    let mut data = Zeroizing::new(serde_json::to_vec(c).map_err(|_| unavailable())?);
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(context),
        &mut *data,
    )
    .map_err(|_| unavailable())?;
    let mut bytes = nonce.to_vec();
    bytes.extend_from_slice(&data);
    Ok(bytes)
}
pub(super) fn unseal(key: &LessSafeKey, context: &str, bytes: &[u8]) -> ApiResult<Credential> {
    if bytes.len() < 28 {
        return Err(unavailable());
    }
    let mut data = Zeroizing::new(bytes[12..].to_vec());
    let plain = key
        .open_in_place(
            Nonce::try_assume_unique_for_key(&bytes[..12]).map_err(|_| unavailable())?,
            Aad::from(context),
            &mut data,
        )
        .map_err(|_| unavailable())?;
    serde_json::from_slice(plain).map_err(|_| unavailable())
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Endpoint {
    host: String,
    port: u16,
    username: String,
    method: String,
    machine_id: Option<String>,
    password: Option<String>,
    private_key: Option<String>,
    certificate: Option<String>,
    passphrase: Option<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Profile {
    name: String,
    #[serde(default, deserialize_with = "explicit_theme")]
    terminal_theme: Option<Option<String>>,
    resume_tmux: Option<bool>,
    jump_host_id: Option<String>,
    #[serde(default)]
    jump_hosts: Vec<Endpoint>,
    #[serde(flatten)]
    endpoint: Endpoint,
}
fn explicit_theme<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Option<String>>, D::Error> {
    Option::<String>::deserialize(d).map(Some)
}
fn check_theme(theme: Option<&str>) -> ApiResult<()> {
    if theme.is_some_and(|v| !crate::domain::accounts::valid_terminal_theme(v)) {
        return Err(ApiError::bad_request("Invalid terminal theme."));
    }
    Ok(())
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Theme {
    #[serde(deserialize_with = "Option::deserialize")]
    terminal_theme: Option<String>,
}
pub(super) async fn set_theme(
    State(app): State<Arc<App>>, h: HeaderMap, Path(id): Path<String>, Json(theme): Json<Theme>,
) -> ApiResult<Json<Value>> {
    let o = owner(&app, &h).await?;
    check_theme(theme.terminal_theme.as_deref())?;
    let changed = app.collection(COLLECTION)
        .update_one(doc! {"_id":parsed(&id)?,"user_id":o}, doc! {"$set":{"terminal_theme":&theme.terminal_theme}})
        .await?;
    if changed.matched_count == 0 { return Err(missing()); }
    Ok(Json(json!({"terminalTheme":theme.terminal_theme})))
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct TmuxPreference {
    resume_tmux: bool,
}

pub(super) async fn set_tmux(
    State(app): State<Arc<App>>,
    h: HeaderMap,
    Path(id): Path<String>,
    Json(pref): Json<TmuxPreference>,
) -> ApiResult<Json<Value>> {
    let owner = owner(&app, &h).await?;
    let change = doc! {"$ne":[{"$ifNull":["$resume_tmux", true]}, pref.resume_tmux]};
    let generation = doc! {"$cond":[change,Uuid::new_v4().to_string(),"$resume_tmux_generation"]};
    let updated = app.collection(COLLECTION).update_one(
        doc!{"_id":parsed(&id)?, "user_id":owner},
        vec![doc!{"$set":{"resume_tmux_generation":generation, "resume_tmux":pref.resume_tmux}}],
    ).await?;
    if updated.matched_count == 0 { return Err(missing()); }
    Ok(Json(json!({"resumeTmux":pref.resume_tmux})))
}
pub(super) struct Hop {
    pub profile_id: ObjectId,
    pub index: Option<usize>,
    pub host: String,
    pub port: u16,
    pub machine_id: Option<ObjectId>,
    pub virtual_binding: Option<virtuals::Binding>,
    pub revision: String,
    pub fingerprint: Option<String>,
    pub credential: Credential,
}
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub(super) struct Scope {
    pub profiles: Vec<(ObjectId, String)>,
    pub machines: Vec<ObjectId>,
    pub virtual_hosts: Vec<virtuals::Binding>,
}
impl Scope {
    pub async fn current(&self, app: &App, owner: ObjectId) -> ApiResult<bool> {
        let clauses: Vec<Document> = self
            .profiles
            .iter()
            .map(|(id, rev)| doc! {"_id":id,"revision":rev})
            .collect();
        let profiles = app
            .collection(COLLECTION)
            .count_documents(doc! {"user_id":owner,"$or":clauses})
            .await?;
        if profiles != self.profiles.len() as u64 {
            return Ok(false);
        }
        for expected in &self.virtual_hosts {
            match virtuals::binding(app, owner, expected.child).await {
                Ok(current) if &current == expected => {}
                Ok(_) => return Ok(false),
                Err(e) if e.status != StatusCode::INTERNAL_SERVER_ERROR => return Ok(false),
                Err(e) => return Err(e),
            }
        }
        if self.machines.is_empty() {
            return Ok(true);
        }
        Ok(app.collection("machines").count_documents(doc!{"_id":{"$in":&self.machines},"user_id":owner,"ssh_terminal_state":{"$ne":"disabled"},"private_owner_revoked":{"$ne":true},"enabled":{"$ne":false},"deletion_pending":{"$ne":true},"kind":{"$ne":"virtual_host"}}).await?==self.machines.len() as u64)
    }
}
fn parsed(s: &str) -> ApiResult<ObjectId> {
    ObjectId::parse_str(s).map_err(|_| missing())
}
pub(super) async fn row(app: &App, owner: ObjectId, id: ObjectId) -> ApiResult<Option<Document>> {
    Ok(app
        .collection(COLLECTION)
        .find_one(doc! {"_id":id,"user_id":owner})
        .await?)
}
fn metadata_endpoint(d: &Document) -> Value {
    json!({"host":store::string(d,"host"),"port":d.get_i32("port").unwrap_or(22),"username":store::string(d,"username"),"method":store::string(d,"method"),"machineId":d.get_object_id("machine_id").ok().map(|v|v.to_hex()),"fingerprint":d.get_str("fingerprint").ok()})
}
fn embedded(d: &Document) -> impl Iterator<Item = &Document> {
    d.get_array("hops")
        .ok()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_document())
}
fn meta(d: &Document) -> Value {
    let mut v = metadata_endpoint(d);
    v["groupId"] = json!(d.get_object_id("group_id").ok().map(|v| v.to_hex()));
    v["hasCredentials"] = json!(d.get_bool("credentials_forgotten") != Ok(true));
    v["resumeTmux"] = json!(d.get_bool("resume_tmux").unwrap_or(true));
    v["terminalTheme"] = json!(d.get_str("terminal_theme").ok());
    v["id"] = json!(store::id(d.get("_id")));
    v["name"] = json!(store::string(d, "name"));
    v["jumpHostId"] = json!(d.get_object_id("jump_host_id").ok().map(|v| v.to_hex()));
    v["jumpHosts"] = json!(embedded(d).map(metadata_endpoint).collect::<Vec<_>>());
    v
}
pub(super) async fn list(State(app): State<Arc<App>>, h: HeaderMap) -> ApiResult<Json<Value>> {
    use futures_util::TryStreamExt;
    let o = owner(&app, &h).await?;
    let rows: Vec<Document> = app
        .collection(COLLECTION)
        .find(doc! {"user_id":o})
        .projection(doc! {"sealed":0,"hops.sealed":0})
        .sort(doc! {"name":1,"_id":1})
        .await?
        .try_collect()
        .await?;
    let machines = address_choices(&app, o).await?;
    let groups = groups::catalog(&app, o, &rows, &machines).await?;
    Ok(Json(
        json!({"hosts":rows.iter().map(meta).collect::<Vec<_>>(),"machines":machines,"groups":groups}),
    ))
}
pub(super) async fn address_choices(app: &App, o: ObjectId) -> ApiResult<Vec<Value>> {
    use futures_util::TryStreamExt;
    let hosts:Vec<Document>=app.collection("machines").find(doc!{"user_id":o,"private_owner_revoked":{"$ne":true},"enabled":{"$ne":false},"deletion_pending":{"$ne":true}}).projection(doc!{"kind":1,"target_ip":1,"virtual_parent":1,"name":1,"public_ip":1,"local_ip":1,"client_os":1,"client_os_id":1,"client_os_name":1,"ssh_group_id":1}).sort(doc!{"name":1}).await?.try_collect().await?;
    let providers: std::collections::HashSet<_> = hosts.iter()
        .filter(|m| m.get_str("kind") != Ok("virtual_host"))
        .filter_map(|m| m.get_object_id("_id").ok()).collect();
    let mut records = std::collections::HashMap::new();
    let prefs = app
        .collection("private_networks")
        .find_one(doc! {"_id":o.to_hex()})
        .await?
        .unwrap_or_default();
    let (_, suffix) = crate::domain::enrollment::preferences(&prefs)?;
    let mut peers = app
        .collection("private_peers")
        .find(doc! {"owner_id":o,"workspace_id":o,"enabled":true,"virtual_deleting":{"$ne":true}})
        .projection(doc! {"machine_id":1,"ip":1,"hostname":1,"kind":1,"virtual_published":1,"target_ip":1,"virtual_parent":1,"credential_hash":1,"enrollment_generation":1,"parent_hash":1,"parent_generation":1})
        .await?;
    while let Some(p) = peers.try_next().await? {
        if let Ok(id) = p.get_object_id("machine_id") {
            records.insert(id, p);
        }
    }
    let mut machines = Vec::new();
    for machine in hosts {
        let Ok(id) = machine.get_object_id("_id") else {
            continue;
        };
        let peer = records.get(&id);
        let virtual_host = machine.get_str("kind") == Ok("virtual_host");
        if virtual_host {
            let Ok(parent) = machine.get_object_id("virtual_parent") else { continue };
            if !providers.contains(&parent) || !peer.zip(records.get(&parent))
                .is_some_and(|(c,p)| virtuals::assigned(&machine,c,p)) { continue; }
        }
        let mut private = Vec::new();
        if let Some(p) = peer {
            if let Ok(host) = p.get_str("hostname") {
                if valid_host(host) { private.push(format!("{host}.{suffix}")); }
            }
            if let Ok(ip) = p.get_str("ip") { private.push(ip.to_owned()); }
        }
        let ip = |field| {
            machine
                .get_str(field)
                .ok()
                .filter(|ip| ip.parse::<std::net::IpAddr>().is_ok())
        };
        if let Some(local) = ip("local_ip") {
            private.push(local.to_owned());
        }
        if !virtual_host { private.sort(); }
        private.dedup();
        let os = machine
            .get_str("client_os")
            .ok()
            .filter(|v| matches!(*v, "windows" | "linux" | "macos"));
        let platform = machine
            .get_str("client_os_name")
            .ok()
            .filter(|v| v.chars().count() <= 160 && !v.chars().any(char::is_control));
        let distro = machine.get_str("client_os_id").ok().filter(|v| {
            v.len() <= 64
                && v.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
        });
        machines.push(json!({
            "id":id.to_hex(), "name":store::string(&machine,"name"), "kind":if virtual_host {"virtual_host"} else {"agent"},
            "groupId":machine.get_object_id("ssh_group_id").ok().map(|v| v.to_hex()),
            "os":os, "platform":platform, "distro":distro,
            "privateAddresses":private, "publicAddresses":ip("public_ip").into_iter().collect::<Vec<_>>()
        }));
    }
    Ok(machines)
}
pub(super) async fn get(
    State(app): State<Arc<App>>,
    h: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let o = owner(&app, &h).await?;
    Ok(Json(meta(
        &row(&app, o, parsed(&id)?).await?.ok_or_else(missing)?,
    )))
}
fn context(owner: ObjectId, id: ObjectId, index: Option<usize>) -> String {
    match index {
        None => aad(owner, id),
        Some(i) => format!("{}:hop:{i}", aad(owner, id)),
    }
}
fn valid_host(host: &str) -> bool {
    host.parse::<std::net::IpAddr>().is_ok()
        || (!host.is_empty()
            && host.len() <= 253
            && host.split('.').all(|l| {
                !l.is_empty()
                    && l.len() <= 63
                    && !l.starts_with('-')
                    && !l.ends_with('-')
                    && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            }))
}
async fn endpoint(
    app: &App,
    o: ObjectId,
    id: ObjectId,
    index: Option<usize>,
    e: Endpoint,
    old: Option<&Document>,
    key: &LessSafeKey,
) -> ApiResult<Document> {
    let host = e.host.trim().trim_end_matches('.').to_ascii_lowercase();
    if !valid_host(&host)
        || e.port == 0
        || e.username.is_empty()
        || e.username.len() > 255
        || e.username.chars().any(char::is_control)
    {
        return Err(ApiError::bad_request(
            "Enter a valid SSH host, port, and username.",
        ));
    }
    let mut mid = e.machine_id.as_deref().map(parsed).transpose()?;
    // Resolve typed private DNS through the workspace's current naming directory.
    if mid.is_none() && host.contains('.') && host.parse::<std::net::IpAddr>().is_err() {
        if let Some(state) = app
            .collection("private_name_directory_state")
            .find_one(doc! {"_id":o.to_hex(),"ready":true,"namespace_schema":1})
            .await?
        {
            if let Some(peer) =
                crate::private_sparse::name_peer(app, o, &host, store::string(&state, "generation"))
                    .await?
            {
                let p = app
                    .collection("private_peers")
                    .find_one(doc! {"_id":peer,"owner_id":o,"workspace_id":o,"enabled":true})
                    .projection(doc! {"machine_id":1})
                    .await?
                    .ok_or_else(missing)?;
                mid = Some(p.get_object_id("machine_id").map_err(|_| missing())?);
            }
        }
    }
    if let Some(m) = mid {
        let row = machine(app, o, m).await?;
        if row.get_str("kind") == Ok("virtual_host") {
            let peer = virtuals::assignment(app,o,&row).await?;
            let prefs = app.collection("private_networks").find_one(doc!{"_id":o.to_hex()}).await?.unwrap_or_default();
            let (_,suffix) = crate::domain::enrollment::preferences(&prefs)?;
            let dns = format!("{}.{}", peer.get_str("hostname").map_err(|_| missing())?, suffix);
            if host != dns && peer.get_str("ip") != Ok(host.as_str()) {
                return Err(ApiError::bad_request("Choose this virtual host’s private name or assigned IP."));
            }
        }
    }
    let same = old.is_some_and(|r| {
        r.get_str("host") == Ok(host.as_str())
            && r.get_i32("port") == Ok(e.port.into())
            && r.get_object_id("machine_id").ok() == mid
    });
    let reuse = e.password.is_none()
        && e.private_key.is_none()
        && e.certificate.is_none()
        && e.passphrase.is_none();
    let scope = context(o, id, index);
    let encrypted = if reuse {
        let r = old
            .filter(|r| same && r.get_bool("credentials_forgotten") != Ok(true) && r.get_str("method") == Ok(e.method.as_str()))
            .ok_or_else(|| ApiError::bad_request("Supply credentials for this SSH endpoint."))?;
        let mut c = unseal(
            key,
            &scope,
            r.get_binary_generic("sealed").map_err(|_| unavailable())?,
        )?;
        c.username = e.username.clone();
        seal(key, &scope, &c)?
    } else {
        let c = Credential {
            username: e.username.clone(),
            port: e.port,
            method: e.method.clone(),
            password: e.password.unwrap_or_default(),
            private_key: e.private_key.unwrap_or_default(),
            certificate: e.certificate.unwrap_or_default(),
            passphrase: e.passphrase.unwrap_or_default(),
        };
        let c = tokio::task::spawn_blocking(move || {
            c.validate()?;
            Ok::<_, ApiError>(c)
        })
        .await
        .map_err(|_| unavailable())??;
        seal(key, &scope, &c)?
    };
    let mut d = doc! {"host":host,"machine_id":mid,"username":e.username,"method":e.method,"port":i32::from(e.port),"sealed":Binary{subtype:BinarySubtype::Generic,bytes:encrypted}};
    if let Some(fp) = old
        .filter(|_| same)
        .and_then(|r| r.get_str("fingerprint").ok())
    {
        d.insert("fingerprint", fp);
    }
    Ok(d)
}
const MAX_HOPS: usize = 8;
async fn chain(app: &App, o: ObjectId, id: ObjectId, first: Document) -> ApiResult<Vec<Document>> {
    let mut docs = Vec::new();
    let mut seen = std::collections::HashSet::from([id]);
    let mut count = 0;
    let mut next = Some(first);
    while let Some(d) = next.take() {
        count += 1 + embedded(&d).count();
        if count > MAX_HOPS {
            return Err(ApiError::bad_request(
                "SSH jump chains support up to eight endpoints.",
            ));
        }
        let parent = d.get_object_id("jump_host_id").ok();
        docs.push(d);
        if let Some(p) = parent {
            if !seen.insert(p) {
                return Err(ApiError::bad_request("SSH jump profiles contain a cycle."));
            }
            next = Some(row(app, o, p).await?.ok_or_else(missing)?);
        }
    }
    docs.reverse();
    Ok(docs)
}
pub(super) async fn resolve(
    app: &App,
    o: ObjectId,
    id: ObjectId,
    d: Document,
) -> ApiResult<(Vec<Hop>, Scope)> {
    let mut route = Vec::new();
    let mut scope = Scope {
        profiles: Vec::new(),
        machines: Vec::new(),
        virtual_hosts: Vec::new(),
    };
    for d in chain(app, o, id, d).await? {
        let pid = d.get_object_id("_id").map_err(|_| unavailable())?;
        if d.get_bool("credentials_forgotten") == Ok(true) {
            return Err(ApiError::bad_request("Configure the saved credentials for this SSH host before connecting."));
        }
        let revision = store::string(&d, "revision");
        scope.profiles.push((pid, revision.to_owned()));
        let k = encryption_key(app, o, pid).await?;
        for (index, e) in embedded(&d)
            .enumerate()
            .map(|(i, e)| (Some(i), e))
            .chain(std::iter::once((None, &d)))
        {
            let machine_id = e.get_object_id("machine_id").ok();
            let mut virtual_binding = None;
            if let Some(m) = machine_id {
                let row = machine(app, o, m).await?;
                if row.get_str("kind") == Ok("virtual_host") {
                    let b = virtuals::binding(app,o,m).await?;
                    scope.virtual_hosts.push(b.clone());
                    virtual_binding = Some(b);
                } else if !scope.machines.contains(&m) {
                    scope.machines.push(m);
                }
            }
            route.push(Hop {
                profile_id: pid,
                index,
                host: store::string(e, "host").into(),
                port: u16::try_from(e.get_i32("port").map_err(|_| unavailable())?)
                    .map_err(|_| unavailable())?,
                machine_id,
                virtual_binding,
                revision: revision.into(),
                fingerprint: e.get_str("fingerprint").ok().map(str::to_owned),
                credential: unseal(
                    &k,
                    &context(o, pid, index),
                    e.get_binary_generic("sealed").map_err(|_| unavailable())?,
                )?,
            });
        }
    }
    Ok((route, scope))
}
pub(super) async fn create(
    State(app): State<Arc<App>>,
    h: HeaderMap,
    Json(p): Json<Profile>,
) -> ApiResult<Json<Value>> {
    save(&app, owner(&app, &h).await?, ObjectId::new(), p, true).await
}
pub(super) async fn put(
    State(app): State<Arc<App>>,
    h: HeaderMap,
    Path(id): Path<String>,
    Json(p): Json<Profile>,
) -> ApiResult<Json<Value>> {
    save(&app, owner(&app, &h).await?, parsed(&id)?, p, false).await
}
pub(super) async fn draft(
    app: &App,
    o: ObjectId,
    id: ObjectId,
    p: Profile,
    new: bool,
) -> ApiResult<(Document, Option<Document>)> {
    let name = p.name.trim();
    if name.is_empty() || name.chars().count() > 80 || p.jump_hosts.len() >= MAX_HOPS {
        return Err(ApiError::bad_request(
            "Invalid SSH profile name or jump chain.",
        ));
    }
    let old = row(app, o, id).await?;
    if !new && old.is_none() {
        return Err(missing());
    }
    let jump = p.jump_host_id.as_deref().map(parsed).transpose()?;
    let k = encryption_key(app, o, id).await?;
    let mut d = endpoint(app, o, id, None, p.endpoint, old.as_ref(), &k).await?;
    if let Some(resume) = p.resume_tmux {
        let previous = old.as_ref().and_then(|d| d.get_bool("resume_tmux").ok()).unwrap_or(true);
        d.insert("resume_tmux", resume);
        if previous != resume {
            d.insert("resume_tmux_generation", Uuid::new_v4().to_string());
        }
    }
    if let Some(theme) = p.terminal_theme {
        check_theme(theme.as_deref())?;
        d.insert("terminal_theme", theme);
    }
    let mut hops = Vec::new();
    for (i, e) in p.jump_hosts.into_iter().enumerate() {
        hops.push(
            endpoint(
                app,
                o,
                id,
                Some(i),
                e,
                old.as_ref().and_then(|d| embedded(d).nth(i)),
                &k,
            )
            .await?,
        );
    }
    d.extend(doc!{"_id":id,"name":name,"hops":hops,"jump_host_id":jump,"user_id":o,"revision":Uuid::new_v4().to_string()});
    Ok((d, old))
}
async fn save(
    app: &App,
    o: ObjectId,
    id: ObjectId,
    p: Profile,
    new: bool,
) -> ApiResult<Json<Value>> {
    let (mut d, old) = draft(app, o, id, p, new).await?;
    let _guard = app.connection_lock.lock().await;
    chain(app, o, id, d.clone()).await?;
    for e in embedded(&d) {
        if let Ok(mid) = e.get_object_id("machine_id") {
            machine(app, o, mid).await?;
        }
    }
    if let Ok(mid) = d.get_object_id("machine_id") {
        let machine = machine(app, o, mid).await?;
        if new {
            if let Ok(group) = machine.get_object_id("ssh_group_id") {
                d.insert("group_id", group);
            }
        }
    }
    if new {
        app.collection(COLLECTION).insert_one(&d).await?;
    } else {
        let old = old
            .as_ref()
            .expect("existing profile checked before update");
        // A concurrent first-use confirmation or host-key change must survive a settings edit.
        let mut filter = doc! {"_id":id,"user_id":o,"revision":store::string(old,"revision"),"fingerprint":old.get_str("fingerprint").ok()};
        if d.contains_key("resume_tmux") {
            filter.insert("resume_tmux_generation", old.get("resume_tmux_generation"));
        }
        // An in-flight edit must not restore credentials that were just forgotten.
        filter.insert("credentials_forgotten", old.get("credentials_forgotten"));
        for (i, hop) in embedded(old).enumerate() {
            filter.insert(
                format!("hops.{i}.fingerprint"),
                hop.get_str("fingerprint").ok(),
            );
        }
        // Update only profile fields so concurrent theme and group changes survive.
        d.remove("_id");
        let mut removed = doc! {"credentials_forgotten":""};
        if !d.contains_key("fingerprint") {
            removed.insert("fingerprint", "");
        }
        let update = doc! {"$set":&d,"$unset":removed};
        d = app.collection(COLLECTION).find_one_and_update(filter, update)
            .return_document(mongodb::options::ReturnDocument::After)
            .await?
            .ok_or_else(|| ApiError::new(StatusCode::CONFLICT, "SSH profile changed. Reload and retry."))?;
    }
    Ok(Json(meta(&d)))
}
pub(super) async fn forget_credentials(
    State(app): State<Arc<App>>, h: HeaderMap, Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let owner = owner(&app, &h).await?;
    // The endpoint's encrypted envelope contains its password, private key, passphrase and certificate.
    // Jump endpoints have their own envelopes. Keep the profile revision so existing PTYs continue.
    let row = app.collection(COLLECTION).find_one_and_update(
        doc!{"_id":parsed(&id)?,"user_id":owner},
        doc!{"$unset":{"sealed":"","username":""},"$set":{"credentials_forgotten":true}},
    ).return_document(mongodb::options::ReturnDocument::After)
        .projection(doc!{"sealed":0,"hops.sealed":0}).await?.ok_or_else(missing)?;
    Ok(Json(meta(&row)))
}
pub(super) async fn remove(
    State(app): State<Arc<App>>,
    h: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    let o = owner(&app, &h).await?;
    let id = parsed(&id)?;
    let _g = app.connection_lock.lock().await;
    if app
        .collection(COLLECTION)
        .count_documents(doc! {"user_id":o,"jump_host_id":id})
        .await?
        > 0
    {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "Remove this jump host from its dependent SSH profiles first.",
        ));
    }
    if app
        .collection(COLLECTION)
        .delete_one(doc! {"_id":id,"user_id":o})
        .await?
        .deleted_count
        == 0
    {
        return Err(missing());
    }
    app.registered_shells.revoke_profile(o, id);
    Ok(StatusCode::NO_CONTENT)
}

/// Secrets are only read from the vault after owner-scoped step-up verification.
pub(super) async fn reveal_credentials(State(app): State<Arc<App>>, h: HeaderMap, Path(id): Path<String>) -> ApiResult<Json<Value>> {
    let o = owner(&app, &h).await?;
    let id = parsed(&id)?;
    // The outer browser middleware holds the account lifecycle read guard.
    crate::auth::secret_access::require(&app, &h, &format!("ssh-host:{id}")).await?;
    let d = row(&app,o,id).await?.ok_or_else(missing)?;
    if d.get_bool("credentials_forgotten") == Ok(true) { return Err(ApiError::bad_request("No saved credentials for this host.")); }
    let k = encryption_key(&app,o,id).await?;
    let mut entries = Vec::new();
    for (index,e) in std::iter::once((None,&d)).chain(embedded(&d).enumerate().map(|(i,e)|(Some(i),e))) {
        let c = unseal(&k,&context(o,id,index),e.get_binary_generic("sealed").map_err(|_|unavailable())?)?;
        entries.push(json!({"hopIndex":index,"credential":c}));
    }
    Ok(Json(json!({"entries":entries})))
}
