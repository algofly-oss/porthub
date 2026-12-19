//! Use the existing private installer protocol. Never forward an installer
//! capability or the resulting credential to a different origin.
use reqwest::{header::ACCEPT, Client, Response};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::time::Duration;
use url::Url;
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    InvalidLink,
    Unavailable,
    Expired,
    WrongDevice,
    InvalidResponse,
}

#[derive(Deserialize)]
struct Metadata {
    format_version: u32,
    kind: String,
    server: String,
    peer_id: String,
    workspace: String,
    ticket: String,
}
impl Drop for Metadata {
    fn drop(&mut self) {
        self.ticket.zeroize();
    }
}

#[derive(Deserialize, Serialize)]
struct Credentials {
    peer_id: String,
    workspace: String,
    token: String,
}
impl Drop for Credentials {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

/// Persist only in platform-protected storage. No Debug or Display implementation.
#[derive(Serialize, Deserialize)]
pub struct Profile {
    server: String,
    #[serde(flatten)]
    credentials: Credentials,
}

impl Profile {
    pub(crate) fn child(&self, id: &str, token: &str) -> Result<Self, Error> {
        let (owner, machine) = id.split_once(':').ok_or(Error::WrongDevice)?;
        if owner != self.workspace() || !oid(machine) || !secret(token) || id == self.peer() {
            return Err(Error::WrongDevice);
        }
        Ok(Self {
            server: self.server.clone(),
            credentials: Credentials {
                peer_id: id.to_owned(),
                workspace: owner.to_owned(),
                token: token.to_owned(),
            },
        })
    }
    pub(crate) fn token(&self) -> &str {
        &self.credentials.token
    }
    pub fn server(&self) -> &str {
        &self.server
    }
    pub fn peer(&self) -> &str {
        &self.credentials.peer_id
    }
    pub fn workspace(&self) -> &str {
        &self.credentials.workspace
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let profile: Profile = serde_json::from_slice(bytes).map_err(|_| Error::InvalidResponse)?;
        let (workspace, machine) = profile.peer().split_once(':').ok_or(Error::WrongDevice)?;
        if !oid(workspace)
            || !oid(machine)
            || workspace != profile.workspace()
            || !secret(&profile.credentials.token)
            || authority(&profile.server)? != profile.server
        {
            return Err(Error::WrongDevice);
        }
        Ok(profile)
    }

    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        serde_json::to_vec(self)
            .map(Zeroizing::new)
            .map_err(|_| Error::InvalidResponse)
    }
}

fn secret(s: &str) -> bool {
    (32..=200).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}
fn oid(s: &str) -> bool {
    s.len() == 24 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn https(raw: &str) -> Result<Url, Error> {
    if raw.len() > 2048 || raw.bytes().any(|b| b <= 32 || b == b'\\') {
        return Err(Error::InvalidLink);
    }
    let url = Url::parse(raw).map_err(|_| Error::InvalidLink)?;
    if url.scheme() != "https"
        || !url.has_host()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(Error::InvalidLink);
    }
    Ok(url)
}

fn authority(raw: &str) -> Result<String, Error> {
    let url = https(raw)?;
    if url.path() != "/" {
        return Err(Error::InvalidLink);
    }
    Ok(url.origin().ascii_serialization())
}

fn installer(raw: &str) -> Result<Url, Error> {
    let url = https(raw)?;
    let code = url
        .path()
        .strip_prefix("/install/")
        .ok_or(Error::InvalidLink)?;
    if code.len() != 32 || !code.bytes().all(|b| b.is_ascii_alphanumeric()) || raw != url.as_str() {
        return Err(Error::InvalidLink);
    }
    Ok(url)
}

pub(crate) fn client() -> Result<Client, Error> {
    Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|_| Error::Unavailable)
}

async fn read<T: DeserializeOwned>(mut response: Response) -> Result<T, Error> {
    match response.status().as_u16() {
        200 => (),
        401 | 403 | 404 | 409 | 410 => return Err(Error::Expired),
        _ => return Err(Error::Unavailable),
    }
    let mut bytes = Zeroizing::new(Vec::new());
    while let Some(chunk) = response.chunk().await.map_err(|_| Error::Unavailable)? {
        if bytes.len() + chunk.len() > 65536 {
            return Err(Error::InvalidResponse);
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| Error::InvalidResponse)
}

pub struct Pending {
    server: String,
    data: Metadata,
}

impl Pending {
    fn verify(link: &Url, machine: &str, data: Metadata) -> Result<Self, Error> {
        let server = authority(&data.server)?;
        if data.format_version != 1
            || data.kind != "private"
            || !oid(machine)
            || !oid(&data.workspace)
            || data.peer_id != format!("{}:{machine}", data.workspace)
            || !secret(&data.ticket)
            || server != link.origin().ascii_serialization()
        {
            return Err(Error::WrongDevice);
        }
        Ok(Self { server, data })
    }

    /// Call only after the user confirms the displayed server.
    pub async fn preview(raw: &str) -> Result<Self, Error> {
        let link = installer(raw)?;
        let response = client()?
            .get(link.clone())
            .header(ACCEPT, "application/json")
            .send()
            .await
            .map_err(|_| Error::Unavailable)?;
        let machine = response
            .headers()
            .get("x-porthub-machine-id")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        Self::verify(&link, &machine, read(response).await?)
    }

    pub fn server(&self) -> &str {
        &self.server
    }
    pub fn peer(&self) -> &str {
        &self.data.peer_id
    }

    /// Exchange once, only after the native host has prepared protected storage.
    pub async fn enroll(self) -> Result<Profile, Error> {
        let response = client()?
            .post(format!("{}/api/access/private/bootstrap", self.server))
            .json(&serde_json::json!({"ticket":self.data.ticket}))
            .send()
            .await
            .map_err(|_| Error::Unavailable)?;
        self.finish(read(response).await?)
    }

    fn finish(self, credentials: Credentials) -> Result<Profile, Error> {
        if credentials.peer_id != self.data.peer_id
            || credentials.workspace != self.data.workspace
            || !secret(&credentials.token)
        {
            return Err(Error::WrongDevice);
        }
        Ok(Profile {
            server: self.server,
            credentials,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const WORKSPACE: &str = "0123456789abcdef01234567";
    const DEVICE: &str = "abcdef0123456789abcdef01";
    const SERVER: &str = "https://gateway.example";
    fn link() -> Url {
        installer(&format!("{SERVER}/install/{}", "a".repeat(32))).unwrap()
    }
    fn metadata() -> Metadata {
        Metadata {
            format_version: 1,
            kind: "private".into(),
            server: SERVER.into(),
            workspace: WORKSPACE.into(),
            peer_id: format!("{WORKSPACE}:{DEVICE}"),
            ticket: "t".repeat(43),
        }
    }
    fn credentials() -> Credentials {
        Credentials {
            workspace: WORKSPACE.into(),
            peer_id: format!("{WORKSPACE}:{DEVICE}"),
            token: "k".repeat(43),
        }
    }
    #[test]
    fn only_canonical_https_installer_links() {
        let url = link();
        for raw in [
            url.as_str().replace("https:", "http:"),
            url.as_str().replace("//", "//someone@"),
            format!("{url}?next=evil"),
            format!("{url}#fragment"),
            format!("{url}/"),
            url.as_str().replace("install", "join"),
            url.as_str().replace("install", "x/../install"),
            format!("{SERVER}/install/short"),
        ] {
            assert!(installer(&raw).is_err());
        }
    }
    #[test]
    fn verify_issuer_and_device_before_spending_ticket() {
        let mut data = metadata();
        data.server = "https://other.example".into();
        assert!(Pending::verify(&link(), DEVICE, data).is_err());
        let mut data = metadata();
        data.kind = "public".into();
        assert!(Pending::verify(&link(), DEVICE, data).is_err());
        assert!(Pending::verify(&link(), WORKSPACE, metadata()).is_err());
        let pending = Pending::verify(&link(), DEVICE, metadata()).unwrap();
        let mut wrong = credentials();
        wrong.workspace = DEVICE.into();
        assert!(pending.finish(wrong).is_err());
    }
    #[test]
    fn stored_profile_is_scoped_and_does_not_retain_the_installer() {
        let pending = Pending::verify(&link(), DEVICE, metadata()).unwrap();
        let bytes = pending.finish(credentials()).unwrap().encode().unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains("ticket"));
        let saved = Profile::decode(&bytes).unwrap();
        assert_eq!(saved.server(), SERVER);
        assert_eq!(saved.workspace(), WORKSPACE);
        assert_eq!(saved.peer(), format!("{WORKSPACE}:{DEVICE}"));
        let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        value["server"] = "http://untrusted.example".into();
        assert!(Profile::decode(&serde_json::to_vec(&value).unwrap()).is_err());
    }
}
