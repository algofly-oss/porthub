//! Public guest calls deliberately use a client with no cookie store. Only owner
//! and isolation checks supply a fixture cookie explicitly.
use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use tokio::net::TcpStream;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

struct Guest {
    url: String,
    token: String,
    id: String,
}

impl Guest {
    async fn join(http: &reqwest::Client, url: &str, label: &str) -> Result<Self> {
        let body: Value = http
            .post(format!("{url}/join"))
            .json(&json!({"displayName":label, "kind":"agent"}))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        Ok(Self {
            url: url.to_owned(),
            token: body["clientToken"]
                .as_str()
                .context("participant bearer")?
                .into(),
            id: body["participantId"]
                .as_str()
                .context("participant ID")?
                .into(),
        })
    }

    fn output(&self, http: &reqwest::Client, cursor: u64, wait: u64) -> reqwest::RequestBuilder {
        http.get(format!("{}/output", self.url))
            .bearer_auth(&self.token)
            .query(&[("cursor", cursor), ("waitMs", wait)])
    }

    async fn socket(&self) -> Result<Socket> {
        let url = self.url.replacen("http://", "ws://", 1);
        let (mut socket, _) = connect_async(format!("{url}/stream")).await?;
        socket
            .send(Message::Text(
                json!({"type":"join","clientToken":self.token})
                    .to_string()
                    .into(),
            ))
            .await?;
        let ready = tokio::time::timeout(Duration::from_secs(5), socket.next())
            .await?
            .context("missing public stream acknowledgement")??;
        let value: Value = serde_json::from_str(ready.to_text()?)?;
        ensure!(value["type"] == "ready");
        Ok(socket)
    }
}

pub(super) struct ActiveGuest {
    guest: Guest,
    socket: Socket,
}

impl ActiveGuest {
    pub(super) async fn expect_closed(mut self, http: &reqwest::Client) -> Result<()> {
        let response = self.guest.output(http, 0, 0).send().await?;
        ensure!(
            response.status() == StatusCode::NOT_FOUND,
            "revoked participant read: {}",
            response.status()
        );
        tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(message) = self.socket.next().await {
                if matches!(message?, Message::Close(_)) {
                    return anyhow::Ok(());
                }
            }
            Ok(())
        })
        .await??;
        Ok(())
    }
}

async fn share(
    http: &reqwest::Client,
    base: &str,
    config: &str,
    owner: &str,
    permission: &str,
) -> Result<String> {
    let result: Value = http
        .post(config)
        .header("cookie", owner)
        .json(&json!({"permission":permission}))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    ensure!(result["active"] == true && result["permission"] == permission);
    let url =
        reqwest::Url::parse(base)?.join(result["url"].as_str().context("public link URL")?)?;
    // Follow the generated public path through the fixture's local HTTP listener.
    Ok(format!("{base}{}", url.path()))
}

async fn read_marker(socket: &mut Socket, marker: &str) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut bytes = Vec::new();
        while let Some(message) = socket.next().await {
            if let Message::Binary(data) = message? {
                bytes.extend_from_slice(&data);
                if bytes.windows(marker.len()).any(|w| w == marker.as_bytes()) {
                    return Ok(());
                }
                let discard = bytes.len().saturating_sub(marker.len() - 1);
                bytes.drain(..discard);
            }
        }
        anyhow::bail!("socket closed before fixture marker")
    })
    .await?
}

pub(super) async fn exercise(
    app: &Arc<App>,
    http: &reqwest::Client,
    base: &str,
    session: &str,
    owner: &str,
    foreign: &str,
    password: &str,
    detailed: bool,
    owner_stream: &mut Socket,
) -> Result<ActiveGuest> {
    let config = format!("{base}/api/ssh-sessions/{session}/share");
    if detailed {
        for request in [
            http.post(&config).json(&json!({"permission":"read"})),
            http.delete(&config),
        ] {
            ensure!(
                request.header("cookie", foreign).send().await?.status() == StatusCode::NOT_FOUND
            );
        }
        let bogus = format!("{base}/s/terminal/{}", Uuid::new_v4().simple());
        ensure!(
            http.get(bogus)
                .header("accept", "application/json")
                .send()
                .await?
                .status()
                == StatusCode::NOT_FOUND
        );
    }
    if detailed {
        let default: Value = http
            .post(&config)
            .header("cookie", owner)
            .json(&json!({}))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        ensure!(default["permission"] == "control");
        let same: Value = http
            .post(&config)
            .header("cookie", owner)
            .json(&json!({"permission":"control"}))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        ensure!(default["url"] == same["url"]);
    }
    let url = share(http, base, &config, owner, "read").await?;
    if detailed {
        let again = share(http, base, &config, owner, "read").await?;
        ensure!(again == url);
        let reopened: Value = http
            .get(&config)
            .header("cookie", owner)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        ensure!(reopened["url"].as_str().is_some_and(|p| url.ends_with(p)));
        let manifest: Value = http
            .get(&url)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        for field in ["join", "stream", "output", "leave", "instructions"] {
            ensure!(manifest.get(field).is_some(), "manifest missing {field}");
        }
    }
    if detailed {
        let html = http
            .get(&url)
            .header("accept", "text/html")
            .header("accept-encoding", "gzip")
            .send()
            .await?
            .error_for_status()?;
        ensure!(
            html.headers()
                .get("referrer-policy")
                .and_then(|v| v.to_str().ok())
                == Some("no-referrer")
        );
        ensure!(html.headers().get("content-encoding").is_none());
        ensure!(html.headers()["cache-control"]
            .to_str()?
            .contains("no-store"));
        let body = html.text().await?;
        ensure!(body.contains("Guest terminal fixture"));
        let guide = body
            .split_once("<noscript>")
            .and_then(|(_, rest)| rest.split_once("</noscript>"))
            .map(|(guide, _)| guide)
            .context("HTML missing static discovery instructions")?;
        let pre = guide
            .split_once("<pre>")
            .and_then(|(_, rest)| rest.split_once("</pre>"))
            .map(|(pre, _)| pre)
            .context("protocol JSON missing from HTML")?;
        let decoded = pre
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&amp;", "&");
        let embedded: Value = serde_json::from_str(&decoded)?;
        ensure!(embedded["protocol"] == "porthub-terminal-v1");
        ensure!(
            embedded["join"]
                .as_str()
                .is_some_and(|path| path.ends_with("/join"))
                && embedded["input"]
                    .as_str()
                    .is_some_and(|path| path.ends_with("/input"))
        );
        ensure!(embedded["instructions"]
            .as_array()
            .is_some_and(|v| !v.is_empty()));
        let manifest = http
            .get(&url)
            .header("accept", "application/json")
            .send()
            .await?
            .error_for_status()?
            .json::<Value>()
            .await?;
        ensure!(manifest["permission"] == "read" && manifest["join"].as_str().is_some());
        ensure!(manifest["terminalTheme"] == "default");
        let sessions: Value = http.get(format!("{base}/api/ssh-sessions")).header("cookie", owner).send().await?.error_for_status()?.json().await?;
        let profile = sessions["sessions"].as_array().context("sessions")?.iter().find(|s| s["id"] == session).context("shared session")?["hostId"].as_str().context("host profile")?;
        let theme_url = format!("{base}/api/ssh-hosts/{profile}/theme");
        http.patch(&theme_url).header("cookie", owner).json(&json!({"terminalTheme":"ubuntu"})).send().await?.error_for_status()?;
        let themed: Value = http.get(&url).send().await?.error_for_status()?.json().await?;
        ensure!(themed["terminalTheme"] == "ubuntu", "guest must inherit host override");
        http.patch(&theme_url).header("cookie", owner).json(&json!({"terminalTheme":null})).send().await?.error_for_status()?;

        ensure!(!manifest.to_string().contains(password));
    }
    let guest = Guest::join(http, &url, "Guest name supplied by participant").await?;
    let mut socket = guest.socket().await?;
    if detailed {
        let private_link = reqwest::Url::parse(&url)?;
        let raw_token = private_link
            .path_segments()
            .and_then(Iterator::last)
            .context("share token")?;
        ensure!(http.put(format!("{config}/sudo")).header("cookie",owner)
            .json(&json!({"token":raw_token,"enabled":true})).send().await?.status() == StatusCode::BAD_REQUEST);
        ensure!(http.post(format!("{url}/run-with-sudo")).bearer_auth(&guest.token)
            .json(&json!({"action":"identity"})).send().await?.status() == StatusCode::FORBIDDEN);
        let contains_secret = |body: &str| {
            [
                raw_token,
                private_link.path(),
                url.as_str(),
                guest.token.as_str(),
            ]
            .iter()
            .any(|secret| body.contains(secret))
        };
        for endpoint in [
            &config,
            &format!("{base}/api/ssh-sessions/{session}/participants"),
        ] {
            let anonymous = http.get(endpoint).send().await?;
            ensure!(anonymous.status().is_client_error());
            ensure!(!contains_secret(&anonymous.text().await?));
            let other = http.get(endpoint).header("cookie", foreign).send().await?;
            ensure!(other.status() == StatusCode::NOT_FOUND);
            ensure!(!contains_secret(&other.text().await?));
        }
        let listing = http
            .get(format!("{base}/api/ssh-sessions"))
            .header("cookie", owner)
            .send()
            .await?
            .error_for_status()?
            .text()
            .await?;
        let entries = serde_json::from_str::<Value>(&listing)?;
        ensure!(entries["sessions"]
            .as_array()
            .is_some_and(|v| v.iter().any(|row| row["id"] == session)));
        ensure!(
            !contains_secret(&listing),
            "ordinary session listing exposed a share credential"
        );
        for path in ["/s/terminal", "/s/terminal/"] {
            let response = http
                .get(format!("{base}{path}"))
                .header("accept", "application/json")
                .send()
                .await?;
            let status = response.status();
            let body = response.text().await?;
            ensure!(!contains_secret(&body));
            if status.is_success() {
                ensure!(
                    serde_json::from_str::<Value>(&body).is_err(),
                    "unexpected public list response"
                );
            }
        }
        // Use a syntactically valid, different token to exercise lookup rather
        // than only the length check. A participant bearer from the real share
        // cannot authorize reading via an invented share link.
        let replacement = if raw_token.starts_with('A') { "B" } else { "A" };
        let unknown = format!("{base}/s/terminal/{replacement}{}", &raw_token[1..]);
        for request in [
            http.get(&unknown).header("accept", "application/json"),
            http.post(format!("{unknown}/join"))
                .json(&json!({"displayName":"guest"})),
            http.get(format!("{unknown}/output"))
                .bearer_auth(&guest.token),
        ] {
            let denied = request.send().await?;
            ensure!(denied.status() == StatusCode::NOT_FOUND);
            ensure!(!contains_secret(&denied.text().await?));
        }
    }

    if detailed {
        let http_guest = Guest::join(http, &url, "Fixture HTTP client").await?;
        ensure!(http_guest.id != guest.id && http_guest.token != guest.token);
        let manifest = http
            .get(&url)
            .header("accept", "application/json")
            .send()
            .await?
            .error_for_status()?;
        ensure!(manifest.headers()["content-type"]
            .to_str()?
            .starts_with("application/json"));
        let public = manifest.text().await?;
        ensure!(
            !public.contains(password) && !public.contains(owner) && !public.contains(&guest.token)
        );
        ensure!(!public.contains("privateKey") && !public.contains("passphrase"));

        let capture: Value = http_guest
            .output(http, 0, 0)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let before = capture["nextCursor"]
            .as_u64()
            .context("public output cursor")?;
        owner_stream
            .send(Message::Binary(
                b"printf 'PUBLIC-%s\\n' OUTPUT\n".to_vec().into(),
            ))
            .await?;
        read_marker(&mut socket, "PUBLIC-OUTPUT").await?;
        let page: Value = http_guest
            .output(http, before, 1000)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let bytes = STANDARD.decode(page["data"].as_str().context("base64 terminal bytes")?)?;
        ensure!(String::from_utf8_lossy(&bytes).contains("PUBLIC-OUTPUT"));
        let after = page["nextCursor"].as_u64().context("next output cursor")?;
        ensure!(after > before && page["from"] == before);
        let replay: Value = http_guest
            .output(http, before, 0)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        ensure!(
            replay["data"] == page["data"],
            "same cursor must replay the same unchanged terminal bytes"
        );

        let participants: Value = http
            .get(format!("{base}/api/ssh-sessions/{session}/participants"))
            .header("cookie", owner)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let members = participants["participants"]
            .as_array()
            .context("participant list")?;
        ensure!(
            members.iter().any(|p| p["id"] == guest.id)
                && members.iter().any(|p| p["id"] == http_guest.id)
        );
        ensure!(participants["count"].as_u64() == Some(members.len() as u64));
        ensure!(!participants.to_string().contains(&guest.token));
        ensure!(members.iter().all(|m| m["nameVerified"] == false));
        let lease_guest = Guest::join(http, &url, "Idle guest").await?;
        lease_guest
            .output(http, 0, 0)
            .send()
            .await?
            .error_for_status()?;
        let invalid_cursor = guest.output(http, u64::MAX, 0).send().await?;
        ensure!(invalid_cursor.status() == StatusCode::BAD_REQUEST);
        let silent = Guest::join(http, &url, "Silent browser").await?;
        let _unread = silent.socket().await?;
        // The idle HTTP lease and a socket that never reads/responds both expire.
        // Preserve the active browser by flushing tungstenite's automatic Pong.
        for _ in 0..4 {
            tokio::time::timeout(Duration::from_secs(14), async {
                while let Some(frame) = socket.next().await {
                    if let Message::Ping(_) = frame? {
                        socket.flush().await?;
                        return anyhow::Ok(());
                    }
                }
                anyhow::bail!("active guest closed before heartbeat")
            })
            .await??;
            http_guest
                .output(http, after, 0)
                .send()
                .await?
                .error_for_status()?;
        }
        let view: Value = http
            .get(format!("{base}/api/ssh-sessions/{session}/participants"))
            .header("cookie", owner)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let active_ids = view["participants"]
            .as_array()
            .context("participant refresh")?;
        ensure!(active_ids.len() == 2 && active_ids.iter().all(|m| m["id"] != lease_guest.id));
        ensure!(lease_guest.output(http, 0, 0).send().await?.status() == StatusCode::UNAUTHORIZED);

        // Keystrokes on a read-only socket must close it before reaching SSH.
        socket
            .send(Message::Binary(b"readonly-leak".to_vec().into()))
            .await?;
        tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(frame) = socket.next().await {
                if let Message::Close(Some(close)) = frame? {
                    ensure!(u16::from(close.code) == 1008);
                    return anyhow::Ok(());
                }
            }
            anyhow::bail!("read-only client did not receive a policy close")
        })
        .await??;
        let denied = http
            .post(format!("{url}/input"))
            .bearer_auth(&http_guest.token)
            .json(&json!({"sequence":1,"text":"guest-readonly-must-not-run\n"}))
            .send()
            .await?;
        ensure!(denied.status() == StatusCode::FORBIDDEN);
        ensure!(
            http_guest.output(http, u64::MAX, 0).send().await?.status() == StatusCode::BAD_REQUEST
        );
        let active = ActiveGuest {
            socket: http_guest.socket().await?,
            guest: http_guest,
        };
        let reading = active.guest.output(http, after, 20_000);
        let waiting = tokio::spawn(async move { reading.send().await });
        tokio::time::sleep(Duration::from_millis(75)).await;
        ensure!(
            !waiting.is_finished(),
            "long poll did not wait at the current cursor"
        );
        http.delete(&config)
            .header("cookie", owner)
            .send()
            .await?
            .error_for_status()?;
        ensure!(
            tokio::time::timeout(Duration::from_secs(2), waiting)
                .await???
                .status()
                == StatusCode::NOT_FOUND
        );
        active.expect_closed(http).await?;
        ensure!(
            http.get(&url)
                .header("accept", "application/json")
                .send()
                .await?
                .status()
                == StatusCode::NOT_FOUND
        );
        let unavailable = http
            .get(&url)
            .header("accept", "text/html")
            .header("accept-encoding", "gzip")
            .send()
            .await?
            .error_for_status()?
            .text()
            .await?;
        ensure!(
            unavailable.contains("Guest terminal fixture")
                && unavailable.contains("share is unavailable")
        );
        ensure!(
            !unavailable.contains("porthub-terminal-v1") && !unavailable.contains(&guest.token)
        );
        let next = share(http, base, &config, owner, "read").await?;
        ensure!(next != url, "replacement shares need fresh bearer links");
        let control = share(http, base, &config, owner, "control").await?;
        ensure!(
            control != next,
            "changing share permission must rotate its bearer"
        );
        ensure!(
            http.get(&next)
                .header("accept", "application/json")
                .send()
                .await?
                .status()
                == StatusCode::NOT_FOUND
        );
        // Expiry modifies the existing grant and disconnects guests only.
        let deadline = chrono::Utc::now().timestamp_millis() + 60_000;
        let changed: Value = http.patch(&config).header("cookie", owner).json(&json!({"expiresAt":deadline})).send().await?.error_for_status()?.json().await?;
        ensure!(format!("{base}{}", changed["url"].as_str().unwrap()) == control);
        ensure!(changed["expiresAt"] == deadline);
        let unchanged: Value = http.patch(&config).header("cookie", owner).json(&json!({"expiresAt":null})).send().await?.error_for_status()?.json().await?;
        ensure!(unchanged["expiresAt"].is_null() && unchanged["url"] == changed["url"]);
        if std::env::var("PORTHUB_TERMINAL_REDIS_URL").is_ok() {
            let protected: Value = http.post(&config).header("cookie", owner).json(&json!({"permission":"control","password":"Recovery phrase!","expiresAt":deadline})).send().await?.error_for_status()?.json().await?;
            let protected_url = format!("{base}{}", protected["url"].as_str().unwrap());
            let joined: Value = http.post(format!("{protected_url}/join")).json(&json!({"password":"Recovery phrase!"})).send().await?.error_for_status()?.json().await?;
            app.registered_shells.interrupt_transport(Uuid::parse_str(session)?);
            tokio::time::sleep(Duration::from_millis(100)).await;
            http.get(&protected_url).header("accept", "application/json").send().await?.error_for_status()?;
            // Recovered guest logins need no second password; original deadline is kept.
            http.post(format!("{protected_url}/join")).json(&json!({"resumeToken":joined["resumeToken"]})).send().await?.error_for_status()?;
            let recovered: Value = http.get(&config).header("cookie", owner).send().await?.error_for_status()?.json().await?;
            ensure!(recovered["expiresAt"] == deadline && recovered["url"] == protected["url"]);
            use tokio_tungstenite::tungstenite::client::IntoClientRequest;
            let mut request = format!("{base}/api/ssh-sessions/{session}/stream").replacen("http://", "ws://", 1).into_client_request()?;
            request.headers_mut().insert("cookie", owner.parse()?);
            *owner_stream = connect_async(request).await?.0;
            ensure!(matches!(owner_stream.next().await, Some(Ok(Message::Text(_)))));
            let joined: Value = http.post(format!("{protected_url}/join")).json(&json!({"resumeToken":joined["resumeToken"]})).send().await?.error_for_status()?.json().await?;
            let expiring = Guest { url: protected_url.clone(), token: joined["clientToken"].as_str().unwrap().into(), id: joined["participantId"].as_str().unwrap().into() };
            let expiring = ActiveGuest { socket: expiring.socket().await?, guest: expiring };
            http.patch(&config).header("cookie", owner).json(&json!({"expiresAt":chrono::Utc::now().timestamp_millis()+250})).send().await?.error_for_status()?;
            tokio::time::sleep(Duration::from_millis(1100)).await;
            expiring.expect_closed(http).await?;
            owner_stream.send(Message::Binary(b"echo OWNER_AFTER_EXPIRY\n".to_vec().into())).await?;
            read_marker(owner_stream, "OWNER_AFTER_EXPIRY").await?;
        }
        let control = share(http, base, &config, owner, "control").await?;
        let guest = Guest::join(http, &control, "Terminal API fixture").await?;
        let run = || http.post(format!("{control}/run-with-sudo")).bearer_auth(&guest.token)
            .json(&json!({"action":"identity"}));
        let setting = |enabled| http.put(format!("{config}/sudo")).header("cookie", owner)
            .json(&json!({"token":control.rsplit('/').next().unwrap(), "enabled":enabled}));
        ensure!(run().send().await?.status() == StatusCode::FORBIDDEN);
        setting(true).send().await?.error_for_status()?;
        let manifest: Value = http.get(&control).send().await?.json().await?;
        ensure!(manifest["runWithSudo"]["method"] == "POST");
        let joined: Value = http.post(format!("{control}/join")).json(&json!({"kind":"agent"}))
            .send().await?.error_for_status()?.json().await?;
        ensure!(joined["runWithSudo"] == manifest["runWithSudo"]);
        ensure!(joined["instructions"].as_array().unwrap().iter().any(|step| step.as_str().unwrap().contains("runWithSudo.url")));
        ensure!(joined["input"] == manifest["input"] && joined["output"] == manifest["output"]);
        ensure!(http.post(format!("{control}/run-with-sudo")).json(&json!({"action":"identity"}))
            .send().await?.status() == StatusCode::UNAUTHORIZED);
        for _ in 0..2 {
            let result: Value = run().send().await?.error_for_status()?.json().await?;
            ensure!(result == json!({"stdout":"0\n","stderr":"fixture stderr\n","exitCode":0,"truncated":false}));
        }
        setting(false).send().await?.error_for_status()?;
        ensure!(run().send().await?.status() == StatusCode::FORBIDDEN);
        verify_control(http, &control, &guest, owner_stream).await?;
        return Ok(ActiveGuest {
            socket: guest.socket().await?,
            guest,
        });
    }
    Ok(ActiveGuest { guest, socket })
}

async fn verify_control(
    http: &reqwest::Client,
    url: &str,
    agent: &Guest,
    owner: &mut Socket,
) -> Result<()> {
    let browser = Guest::join(http, url, "Unverified browser label").await?;
    let mut ws = browser.socket().await?;
    ws.send(Message::Binary(
        b"printf 'BROWSER-%s\\n' SHARED\n".to_vec().into(),
    ))
    .await?;
    read_marker(owner, "BROWSER-SHARED").await?;
    let text =
        "PH_SHARE_COUNT=$((${PH_SHARE_COUNT:-0}+1)); printf 'COUNT-%s\\n' \"$PH_SHARE_COUNT\"\n";
    let input = |sequence: u64, text: &str| {
        http.post(format!("{url}/input"))
            .bearer_auth(&agent.token)
            .json(&json!({"sequence":sequence,"text":text}))
            .send()
    };
    let accepted: Value = input(1, text).await?.error_for_status()?.json().await?;
    ensure!(
        accepted["accepted"] == true
            && accepted["duplicate"] == false
            && accepted["nextSequence"] == 2
    );
    read_marker(owner, "COUNT-1").await?;
    read_marker(&mut ws, "COUNT-1").await?;
    let duplicate: Value = input(1, text).await?.error_for_status()?.json().await?;
    ensure!(duplicate["duplicate"] == true && duplicate["nextSequence"] == 2);
    ensure!(input(1, "other").await?.status() == StatusCode::CONFLICT);
    ensure!(input(3, "out-of-order").await?.status() == StatusCode::CONFLICT);
    let oversized = input(2, &"A".repeat(32769)).await?.status();
    ensure!(oversized == StatusCode::PAYLOAD_TOO_LARGE || oversized == StatusCode::BAD_REQUEST);
    input(2, "printf 'UNCHANGED-%s\\n' \"$PH_SHARE_COUNT\"\n")
        .await?
        .error_for_status()?;
    read_marker(owner, "UNCHANGED-1").await?;
    read_marker(&mut ws, "UNCHANGED-1").await?;
    // Leave the browser unread while output exceeds the replay window. The
    // owner must still receive the end marker and a stale HTTP cursor must
    // recover from a bounded page with an explicit truncation indication.
    owner
        .send(Message::Binary(
            b"head -c 1114112 /dev/zero | tr '\\000' z; printf 'FLOOD-%s\\n' DONE\n"
                .to_vec()
                .into(),
        ))
        .await?;
    read_marker(owner, "FLOOD-DONE").await?;
    let mut cursor = 0;
    let mut bytes = Vec::new();
    for page in 0..40 {
        let r: Value = agent
            .output(http, cursor, 0)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let start = r["from"].as_u64().context("page start")?;
        if page == 0 {
            ensure!(r["truncated"] == true && start > 0);
        } else {
            ensure!(start == cursor);
        }
        let chunk = STANDARD.decode(r["data"].as_str().context("page bytes")?)?;
        ensure!(chunk.len() <= 32768);
        cursor = r["nextCursor"].as_u64().context("page end")?;
        ensure!(cursor == start + chunk.len() as u64);
        if chunk.is_empty() {
            break;
        }
        bytes.extend_from_slice(&chunk);
    }
    ensure!(bytes.windows(10).any(|w| w == b"FLOOD-DONE"));
    http.post(format!("{url}/leave"))
        .bearer_auth(&browser.token)
        .send()
        .await?
        .error_for_status()?;
    ensure!(!browser
        .output(http, 0, 0)
        .send()
        .await?
        .status()
        .is_success());
    Ok(())
}
