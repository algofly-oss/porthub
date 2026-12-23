//! Private providers are authorized by the API process in the same Core image.
use crate::{Error, Result};
use reqwest::{Client, Method, RequestBuilder};
use std::{sync::LazyLock, time::Duration};
use url::Url;

static CLIENT: LazyLock<Client> = LazyLock::new(|| {
    Client::builder()
        .unix_socket("/run/porthub-inference/providers.sock")
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(2))
        .read_timeout(Duration::from_secs(1200))
        .build()
        .expect("Core inference IPC")
});

fn identity<'a>(owner: &'a str, peer_site: bool, url: &Url) -> Result<(&'a str, String, u16)> {
    let invalid = || {
        Error::bad(
            "Use http://machine.phub:port/v1 or the enrolled private IP and an unprivileged port",
        )
    };
    let owner = if peer_site {
        owner.strip_prefix("peer:").ok_or_else(invalid)?
    } else {
        owner
    };
    if owner.len() != 24
        || !owner.bytes().all(|b| b.is_ascii_hexdigit())
        || url.scheme() != "http"
        || url.path() != "/v1"
        || url.query().is_some()
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(invalid());
    }
    let port = url.port().filter(|p| *p >= 1024).ok_or_else(invalid)?;
    let host = url
        .host_str()
        .ok_or_else(invalid)?
        .trim_end_matches('.')
        .to_string();
    Ok((owner, host, port))
}

pub fn request(owner: &str, url: &Url, method: Method, path: &str) -> Result<RequestBuilder> {
    let (owner, host, port) = identity(owner, crate::optional("PH_PEER_SOCKET").is_some(), url)?;
    Ok(CLIENT
        .request(method, format!("http://localhost{path}"))
        .header("x-provider-owner", owner)
        .header("x-provider-host", host)
        .header("x-provider-port", port))
}
pub async fn resolve(owner: &str, url: &Url) -> Result<String> {
    let unavailable =
        || Error::bad("Private provider must be an active machine enrolled in your account");
    let response = request(owner, url, Method::GET, "/resolve")?
        .timeout(Duration::from_secs(4))
        .send()
        .await
        .map_err(|_| unavailable())?;
    if !response.status().is_success() {
        return Err(unavailable());
    }
    let pin = response.text().await.map_err(|_| unavailable())?;
    if pin.len() != 24 || !pin.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(unavailable());
    }
    Ok(pin)
}

#[test]
fn site_and_endpoint_scope() {
    let raw = "a".repeat(24);
    let peer = format!("peer:{raw}");
    let url = Url::parse("http://worker.phub:18080/v1").unwrap();
    assert!(identity(&raw, true, &url).is_err());
    assert!(identity(&peer, false, &url).is_err());
    assert_eq!(identity(&peer, true, &url).unwrap().0, raw);
    for url in [
        "http://worker.phub:22/v1",
        "http://worker.phub:8080/admin",
        "http://worker.phub:8080/v1?q=a",
        "https://worker.phub:8080/v1",
    ] {
        assert!(identity(&raw, false, &Url::parse(url).unwrap()).is_err());
    }
}
