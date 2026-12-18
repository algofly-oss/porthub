use super::*;
use anyhow::{anyhow, ensure, Context, Result};
use futures_util::{SinkExt, StreamExt};
use russh::{
    keys::{Certificate, PrivateKey, PublicKey},
    server::{self, Auth, Msg, Session},
    Channel, ChannelId, Pty,
};
use std::{
    os::unix::fs::PermissionsExt,
    path::{Path as FsPath, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_tungstenite::{
    connect_async,
    tungstenite::{client::IntoClientRequest, Message},
};
use tokio_util::task::AbortOnDropHandle;

struct Server {
    password: String,
    key: PublicKey,
    cert: Certificate,
    channel: Option<Channel<Msg>>,
    dir: PathBuf,
}
impl server::Handler for Server {
    type Error = anyhow::Error;
    async fn auth_password(&mut self, user: &str, pw: &str) -> Result<Auth> {
        Ok(if user == "fixture" && pw == self.password {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }
    async fn auth_publickey(
        &mut self,
        user: &str,
        key: server::VerifiedPublicKey<'_>,
    ) -> Result<Auth> {
        Ok(
            if user == "fixture" && key.public_key.key_data() == self.key.key_data() {
                Auth::Accept
            } else {
                Auth::reject()
            },
        )
    }
    async fn auth_openssh_certificate(&mut self, user: &str, cert: &Certificate) -> Result<Auth> {
        Ok(
            if user == "fixture" && cert.to_bytes()? == self.cert.to_bytes()? {
                Auth::Accept
            } else {
                Auth::reject()
            },
        )
    }
    async fn channel_open_session(
        &mut self,
        ch: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<()> {
        self.channel = Some(ch);
        reply.accept().await;
        Ok(())
    }
    async fn pty_request(
        &mut self,
        ch: ChannelId,
        _: &str,
        _: u32,
        _: u32,
        _: u32,
        _: u32,
        _: &[(Pty, u32)],
        s: &mut Session,
    ) -> Result<()> {
        s.channel_success(ch)?;
        Ok(())
    }
    async fn shell_request(&mut self, id: ChannelId, s: &mut Session) -> Result<()> {
        let ch = self.channel.take().context("missing channel")?;
        let mut child = tokio::process::Command::new("/usr/bin/script")
            .args(["-qefc", "/bin/sh", "/dev/null"])
            .current_dir(&self.dir)
            .env_clear()
            .env("HOME", &self.dir)
            .env("PATH", "/usr/bin:/bin")
            .env("TERM", "xterm-256color")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = child.stdout.take().unwrap();
        let (mut up, mut down) = tokio::io::split(ch.into_stream());
        s.data(id, b"EARLY_SHELL_BANNER\r\n".as_slice())?;
        s.channel_success(id)?;
        let handle = s.handle();
        tokio::spawn(async move {
            tokio::select! {_=tokio::io::copy(&mut up,&mut stdin)=>{},_=tokio::io::copy(&mut stdout,&mut down)=>{},_=child.wait()=>{}}
            let _ = handle.eof(id).await;
            let _ = handle.exit_status_request(id, 0).await;
            let _ = handle.close(id).await;
        });
        Ok(())
    }
}
fn keypair(dir: &FsPath, name: &str) -> Result<String> {
    let status = std::process::Command::new("ssh-keygen")
        .args(["-q", "-N", "", "-t", "ed25519", "-f"])
        .arg(dir.join(name))
        .status()?;
    ensure!(status.success());
    Ok(std::fs::read_to_string(dir.join(name))?)
}
fn api_error(e: ApiError) -> anyhow::Error {
    anyhow!("{} {}", e.status, e.detail)
}
#[test]
fn scoped_vault_rejects_tampering_and_metadata_never_returns_credentials() -> Result<()> {
    let c = vault::Credential {
        username: "u".into(),
        method: "password".into(),
        port: 22,
        password: "unique-secret".into(),
        private_key: String::new(),
        passphrase: String::new(),
        certificate: String::new(),
    };
    let k = vault::key(&[7; 32]).map_err(api_error)?;
    let bytes = vault::seal(&k, "scope-a", &c).map_err(api_error)?;
    ensure!(!bytes
        .windows(c.password.len())
        .any(|w| w == c.password.as_bytes()));
    assert_eq!(
        vault::unseal(&k, "scope-a", &bytes)
            .map_err(api_error)?
            .password,
        "unique-secret"
    );
    assert!(vault::unseal(&k, "scope-b", &bytes).is_err());
    let mut corrupt = bytes;
    corrupt[0] ^= 1;
    assert!(vault::unseal(&k, "scope-a", &corrupt).is_err());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires isolated Mongo, ssh-keygen and util-linux script"]
async fn registered_shell_browser_fixture() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db = mongodb::Client::with_uri_str(std::env::var("PORTHUB_TEST_MONGO_URI")?)
        .await?
        .database(&format!("ph_ssh_term_{}", Uuid::new_v4().simple()));
    let static_ui = dir.path().join("ui");
    std::fs::create_dir(&static_ui)?;
    std::fs::write(static_ui.join("index.html"), "<title>Fixture dashboard</title>")?;
    std::fs::write(static_ui.join("shared-terminal.html"), "<title>Guest terminal fixture</title>")?;
    // Exported sites include precompressed assets. The gateway must embed the
    // per-link protocol in readable HTML even for clients advertising gzip.
    let template=std::fs::read(static_ui.join("shared-terminal.html"))?;
    let mut compressed=flate2::write::GzEncoder::new(
        std::fs::File::create(static_ui.join("shared-terminal.html.gz"))?,
        flate2::Compression::fast(),
    );
    std::io::Write::write_all(&mut compressed,&template)?;
    compressed.finish()?;
    let app = Arc::new(App::new(
        crate::config::Config {
            ui_root: static_ui.to_string_lossy().into_owned(),
            machine_online_ttl_millis: 600_000,
            ..Default::default()
        },
        db.clone(),
    ));
    app.forward_keys
        .set(porthub_forward_ssh::Master::open(
            &dir.path().join("master"),
        )?)
        .map_err(|_| anyhow!("keys initialized"))?;
    let result = fixture(app, dir.path()).await;
    db.drop().await?;
    db.client().clone().shutdown().await;
    result
}

async fn fixture(app: Arc<App>, dir: &FsPath) -> Result<()> {
    let (owner, id) = (ObjectId::new(), ObjectId::new());
    let token = Uuid::new_v4().to_string();
    let agent = Uuid::new_v4().to_string();
    let password = Uuid::new_v4().to_string();
    app.collection("users")
        .insert_one(doc! {"_id":owner})
        .await?;
    app.collection("user_sessions")
        .insert_one(doc! {"_id":&token,"user_id":owner.to_hex()})
        .await?;
    app.collection("machines").insert_one(doc!{"_id":id,"user_id":owner,"name":"SSH fixture","client_os":"linux","client_os_id":"ubuntu","client_os_name":"Ubuntu 24.04","local_ip":"192.168.50.10","token":&agent,"last_seen_at":mongodb::bson::DateTime::now(),"ssh_terminal_state":"ready"}).await?;
    let cert_key = keypair(dir, "user")?;
    ensure!(std::process::Command::new("ssh-keygen")
        .args(["-q", "-N", "", "-t", "rsa", "-b", "2048", "-m", "PEM", "-f"])
        .arg(dir.join("ec2"))
        .status()?
        .success());
    let pem = std::fs::read_to_string(dir.join("ec2"))?;
    ensure!(pem.starts_with("-----BEGIN RSA PRIVATE KEY-----"));
    let host = keypair(dir, "host")?;
    keypair(dir, "ca")?;
    ensure!(std::process::Command::new("ssh-keygen")
        .current_dir(dir)
        .args(["-q", "-s", "ca", "-I", "fixture", "-n", "fixture", "user.pub"])
        .status()?
        .success());
    let cert_text = std::fs::read_to_string(dir.join("user-cert.pub"))?;
    let cert = Certificate::from_openssh(cert_text.trim())?;
    let key = PublicKey::from_openssh(&std::fs::read_to_string(dir.join("ec2.pub"))?)?;
    let host = PrivateKey::from_openssh(host)?;
    let cfg = Arc::new(server::Config {
        keys: vec![host],
        auth_rejection_time: Duration::from_millis(10),
        ..Default::default()
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let base = format!("http://{addr}");
    let routes = router()
        .merge(crate::registered_ssh_transport::router())
        .with_state(app.clone());
    let _api = AbortOnDropHandle::new(tokio::spawn(
        async move { axum::serve(listener, routes).await },
    ));
    let machine = id.to_hex();
    let work = app.clone();
    let secret = agent.clone();
    let pw = password.clone();
    let temp = dir.to_owned();
    let (disconnect, _) = tokio::sync::broadcast::channel::<()>(1);
    let agent_disconnect = disconnect.clone();
    let expected_child_offer = Arc::new(std::sync::Mutex::new(None::<String>));
    let child_offer = expected_child_offer.clone();
    let _agent = AbortOnDropHandle::new(tokio::spawn(async move {
        loop {
            let mut h = HeaderMap::new();
            work.ssh_transport.deliver(&machine, &mut h);
            if let Some(v) = h.get(crate::registered_ssh_transport::HEADER) {
                let (ticket, target) = v.to_str().unwrap().split_once('/').unwrap();
                if target != "22" {
                    assert_eq!(Some(target), child_offer.lock().unwrap().as_deref());
                }
                let mut req = format!("ws://{addr}/api/machines/client/ssh/{ticket}")
                    .into_client_request()
                    .unwrap();
                req.headers_mut()
                    .insert("authorization", format!("Bearer {secret}").parse().unwrap());
                req.headers_mut()
                    .insert("x-porthub-machine-id", machine.parse().unwrap());
                let handler = Server {
                    password: pw.clone(),
                    key: key.clone(),
                    cert: cert.clone(),
                    channel: None,
                    dir: temp.clone(),
                };
                let cfg = cfg.clone();
                let mut stopped = agent_disconnect.subscribe();
                tokio::spawn(async move {
                    let (sock, _) = connect_async(req).await?;
                    let (mut tx, mut rx) = sock.split();
                    let (s, wire) = tokio::io::duplex(65536);
                    let (mut rd, mut wr) = tokio::io::split(wire);
                    let _up = AbortOnDropHandle::new(tokio::spawn(async move {
                        while let Some(Ok(m)) = rx.next().await {
                            match m {
                                Message::Binary(b) => wr.write_all(&b).await?,
                                Message::Ping(_) | Message::Pong(_) => {}
                                _ => break,
                            }
                        }
                        Ok::<_, std::io::Error>(())
                    }));
                    let _down = AbortOnDropHandle::new(tokio::spawn(async move {
                        let mut b = [0; 8192];
                        loop {
                            let n = rd.read(&mut b).await?;
                            if n == 0 {
                                break;
                            }
                            tx.send(Message::Binary(b[..n].to_vec().into())).await?;
                        }
                        Ok::<_, anyhow::Error>(())
                    }));
                    let server = server::run_stream(cfg, s, handler).await?;
                    tokio::select! { outcome=server => outcome?, _=stopped.recv()=>{} }
                    Ok::<_, anyhow::Error>(())
                });
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    }));
    let cookie_name = &app.config.session_cookie;
    let cookie = format!("{cookie_name}={token}");
    let http = reqwest::Client::new();
    let settings = format!("{base}/api/ssh-hosts");
    if let Ok(export) = std::env::var("PORTHUB_SSH_BROWSER_FIXTURE_DIR") {
        let dir = FsPath::new(&export);
        std::fs::create_dir_all(dir)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        let path = dir.join("fixture.json.tmp");
        std::fs::write(&path,json!({"baseUrl":base,"cookieName":cookie_name,"token":token,"machineId":id.to_hex(),"username":"fixture","password":password,"address":"192.168.50.10","sshPort":22}).to_string())?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        std::fs::rename(path, dir.join("fixture.json"))?;
        tokio::time::timeout(Duration::from_secs(300), async {
            while !dir.join("done").exists() {
                tokio::time::sleep(Duration::from_millis(200)).await
            }
        })
        .await?;
        std::fs::remove_file(dir.join("fixture.json"))?;
    }
    let foreign = ObjectId::new();
    let foreign_token = Uuid::new_v4().to_string();
    app.collection("users")
        .insert_one(doc! {"_id":foreign})
        .await?;
    app.collection("user_sessions")
        .insert_one(doc! {"_id":&foreign_token,"user_id":foreign.to_hex()})
        .await?;
    let foreign_cookie = format!("{cookie_name}={foreign_token}");
    virtual_catalog_fixture(&app, owner, id, &http, &settings, &cookie, &foreign_cookie, &password, &expected_child_offer).await?;
    forget_credentials_fixture(&app, owner, &http, &settings, &cookie, &foreign_cookie).await?;
    let group = http.post(format!("{base}/api/ssh-groups")).header("cookie", &cookie)
        .json(&json!({"name":"Before SSH setup"})).send().await?.error_for_status()?.json::<Value>().await?;
    let machine_group = group["id"].as_str().context("registered machine group")?;
    let registered_url = format!("{settings}/registered:{id}/group");
    let move_registered = |auth: &str, group: Value| http.patch(&registered_url)
        .header("cookie", auth).json(&json!({"groupId":group})).send();
    ensure!(move_registered(&foreign_cookie, Value::Null).await?.status() == StatusCode::NOT_FOUND);
    move_registered(&cookie, json!(machine_group)).await?.error_for_status()?;
    let catalog = http.get(&settings).header("cookie", &cookie).send().await?.error_for_status()?.json::<Value>().await?;
    ensure!(catalog["hosts"] == json!([]) && catalog["groups"][0]["hostCount"] == 1);
    ensure!(catalog["machines"][0]["groupId"] == machine_group);
    move_registered(&cookie, Value::Null).await?.error_for_status()?;
    move_registered(&cookie, json!(machine_group)).await?.error_for_status()?;
    let mut saved: Option<String> = None;
    for method in ["password", "key", "certificate"] {
        let mut c = json!({"name":"Fixture SSH","host":"192.168.50.10","machineId":id.to_hex(),"username":"fixture","method":method,"port":22});
        if method == "password" {
            c["password"] = json!(password)
        } else {
            c["privateKey"] = json!(if method == "certificate" { &cert_key } else { &pem });
            if method == "certificate" {
                c["certificate"] = json!(cert_text)
            }
        }
        if method == "password" {
            let test_url = format!("{settings}/test");
            let submit = |body: Value| {
                http.post(&test_url)
                    .header("cookie", &cookie)
                    .json(&body)
                    .send()
            };
            let challenge = submit(json!({"profile":c})).await?;
            ensure!(challenge.status() == StatusCode::CONFLICT);
            let detail = challenge.json::<Value>().await?["detail"].clone();
            ensure!(detail["position"] == 0 && detail["machineId"] == id.to_hex());
            let confirmation = json!({"position":0,"host":detail["host"],"port":22,"machineId":id.to_hex(),"fingerprint":detail["fingerprint"]});
            let mut wrong = c.clone();
            wrong["password"] = json!("invalid");
            ensure!(
                submit(json!({"profile":wrong,"confirmations":[confirmation]}))
                    .await?
                    .status()
                    == StatusCode::FORBIDDEN
            );
            ensure!(
                submit(json!({"profile":c,"confirmations":[confirmation]}))
                    .await?
                    .error_for_status()?
                    .json::<Value>()
                    .await?["ok"]
                    == true
            );
            ensure!(
                app.collection(vault::COLLECTION)
                    .count_documents(doc! {"user_id":owner})
                    .await?
                    == 0
            );
            let sessions = http
                .get(format!("{base}/api/ssh-sessions"))
                .header("cookie", &cookie)
                .send()
                .await?
                .json::<Value>()
                .await?;
            ensure!(sessions["sessions"] == json!([]));
        }
        let request = if let Some(id) = &saved {
            http.put(format!("{settings}/{id}"))
        } else {
            http.post(&settings)
        };
        let result = request.header("cookie", &cookie).json(&c).send().await?;
        let code = result.status();
        let meta = result.json::<Value>().await?;
        ensure!(code.is_success(), "{code} {meta}");
        let profile = meta["id"]
            .as_str()
            .context("missing profile ID")?
            .to_owned();
        saved = Some(profile.clone());
        ensure!(
            http.get(format!("{settings}/{profile}"))
                .header("cookie", &foreign_cookie)
                .send()
                .await?
                .status()
                == StatusCode::NOT_FOUND
        );
        if method == "password" {
            ensure!(meta["groupId"] == machine_group);
            ensure!(move_registered(&cookie, Value::Null).await?.status() == StatusCode::CONFLICT);
            let catalog = http.get(&settings).header("cookie", &cookie).send().await?.error_for_status()?.json::<Value>().await?;
            ensure!(catalog["groups"][0]["hostCount"] == 1);
            http.delete(format!("{base}/api/ssh-groups/{machine_group}")).header("cookie", &cookie).send().await?.error_for_status()?;
            ensure!(!app.collection("machines").find_one(doc!{"_id":id}).await?.context("registered machine")?.contains_key("ssh_group_id"));
            ensure!(meta["terminalTheme"].is_null() && meta["resumeTmux"] == true);
            let edit = |v: &Value| http.put(format!("{settings}/{profile}")).header("cookie", &cookie).json(v).send();
            let mut opt = c.clone();
            opt["resumeTmux"] = json!(false);
            ensure!(edit(&opt).await?.error_for_status()?.json::<Value>().await?["resumeTmux"] == false);
            let oid = ObjectId::parse_str(&profile)?;
            let collection = app.collection(vault::COLLECTION);
            let generation = || collection.find_one(doc!{"_id":oid});
            let off = generation().await?.context("persisted host")?.get_str("resume_tmux_generation")?.to_owned();
            ensure!(edit(&c).await?.error_for_status()?.json::<Value>().await?["resumeTmux"] == false);
            ensure!(generation().await?.unwrap().get_str("resume_tmux_generation")? == off);
            opt["resumeTmux"] = json!(true);
            ensure!(edit(&opt).await?.error_for_status()?.json::<Value>().await?["resumeTmux"] == true);
            ensure!(generation().await?.unwrap().get_str("resume_tmux_generation")? != off);
            let path = format!("{settings}/{profile}/theme");
            let patch = |auth: &str, theme: Value| http.patch(&path).header("cookie", auth).json(&theme).send();
            let amber = json!({"terminalTheme":"amber"});
            ensure!(patch(&foreign_cookie, amber.clone()).await?.status() == StatusCode::NOT_FOUND);
            ensure!(patch(&cookie, json!({"terminalTheme":"Invalid/theme"})).await?.status() == StatusCode::BAD_REQUEST);
            ensure!(patch(&cookie, json!({})).await?.status().is_client_error());
            ensure!(patch(&cookie, amber).await?.error_for_status()?.json::<Value>().await?["terminalTheme"] == "amber");
            let same = http.put(format!("{settings}/{profile}")).header("cookie", &cookie).json(&c)
                .send().await?.error_for_status()?.json::<Value>().await?;
            ensure!(same["terminalTheme"] == "amber");
            let reset = patch(&cookie, json!({"terminalTheme":null})).await?.error_for_status()?.json::<Value>().await?;
            ensure!(reset["terminalTheme"].is_null());
        }
        let sessions = format!("{base}/api/ssh-sessions");
        let mut req = json!({"hostId":profile,"cols":100,"rows":30,"requestId":Uuid::new_v4()});
        let create = |r: &Value| {
            http.post(&sessions)
                .header("cookie", &cookie)
                .json(r)
                .send()
        };
        req["workspaceId"] = json!(Uuid::new_v4());
        let original = create(&req).await?;
        let opened = if original.status() == StatusCode::CONFLICT {
            let reason = original.json::<Value>().await?;
            ensure!(reason["detail"]["code"] == "host_key_confirmation_required");
            req["trustedHostId"] = reason["detail"]["hostId"].clone();
            req["trustedFingerprint"] = reason["detail"]["fingerprint"].clone();
            create(&req).await?
        } else {
            original
        };
        let code = opened.status();
        let response = opened.json::<Value>().await?;
        ensure!(code.is_success(), "SSH {method}: {code} {response}");
        let session = response["id"].as_str().context("missing session")?;
        ensure!(response["workspaceId"] == req["workspaceId"]);
        let mut same_workspace = req.clone();
        same_workspace["requestId"] = json!(Uuid::new_v4());
        ensure!(create(&same_workspace).await?.json::<Value>().await?["id"] == session);
        ensure!(create(&req).await?.json::<Value>().await?["id"] == session);
        ensure!(
            http.delete(format!("{sessions}/{session}"))
                .header("cookie", &foreign_cookie)
                .send()
                .await?
                .status()
                == StatusCode::NO_CONTENT
        );
        if method == "password" {
            let tmux_url = format!("{settings}/{profile}/tmux");
            let patch = |auth: &str, enabled| http.patch(&tmux_url).header("cookie",auth).json(&json!({"resumeTmux":enabled})).send();
            ensure!(patch(&foreign_cookie,false).await?.status() == StatusCode::NOT_FOUND);
            let oid = ObjectId::parse_str(&profile)?;
            let profile_row = || vault::row(&app, owner, oid);
            let before = profile_row().await.map_err(api_error)?.unwrap();
            ensure!(patch(&cookie,false).await?.error_for_status()?.json::<Value>().await?["resumeTmux"] == false);
            let off = profile_row().await.map_err(api_error)?.unwrap();
            ensure!(off.get("revision") == before.get("revision"));
            ensure!(off.get("resume_tmux_generation") != before.get("resume_tmux_generation"));
            ensure!(patch(&cookie,false).await?.status() == StatusCode::OK);
            ensure!(profile_row().await.map_err(api_error)?.unwrap() == off);
            ensure!(patch(&cookie,true).await?.status() == StatusCode::OK);
            ensure!(create(&req).await?.json::<Value>().await?["id"] == session);
            let mut reuse = c.clone();
            reuse.as_object_mut().unwrap().remove("password");
            let before = vault::row(&app, owner, ObjectId::parse_str(&profile)?)
                .await
                .map_err(api_error)?
                .unwrap();
            let draft = json!({"profile":reuse,"existingHostId":profile});
            ensure!(
                http.post(format!("{settings}/test"))
                    .header("cookie", &foreign_cookie)
                    .json(&draft)
                    .send()
                    .await?
                    .status()
                    == StatusCode::NOT_FOUND
            );
            ensure!(
                http.post(format!("{settings}/test"))
                    .header("cookie", &cookie)
                    .json(&draft)
                    .send()
                    .await?
                    .error_for_status()?
                    .json::<Value>()
                    .await?["ok"]
                    == true
            );
            ensure!(
                before
                    == vault::row(&app, owner, ObjectId::parse_str(&profile)?)
                        .await
                        .map_err(api_error)?
                        .unwrap()
            );
            let groups_url = format!("{base}/api/ssh-groups");
            let group = http
                .post(&groups_url)
                .header("cookie", &cookie)
                .json(&json!({"name":"Servers"}))
                .send()
                .await?
                .error_for_status()?
                .json::<Value>()
                .await?;
            ensure!(group["hostCount"] == 0);
            let gid = group["id"].as_str().context("group ID")?;
            let group_url = format!("{groups_url}/{gid}");
            let move_url = format!("{settings}/{profile}/group");
            let before = vault::row(&app, owner, ObjectId::parse_str(&profile)?)
                .await
                .map_err(|e| anyhow!("{}", e.detail))?
                .unwrap();
            ensure!(
                http.patch(&move_url)
                    .header("cookie", &foreign_cookie)
                    .json(&json!({"groupId":gid}))
                    .send()
                    .await?
                    .status()
                    == StatusCode::NOT_FOUND
            );
            ensure!(
                http.delete(&group_url)
                    .header("cookie", &foreign_cookie)
                    .send()
                    .await?
                    .status()
                    == StatusCode::NOT_FOUND
            );
            ensure!(
                http.patch(&move_url)
                    .header("cookie", &cookie)
                    .json(&json!({"groupId":gid}))
                    .send()
                    .await?
                    .status()
                    == StatusCode::NO_CONTENT
            );
            let renamed = http
                .patch(&group_url)
                .header("cookie", &cookie)
                .json(&json!({"name":"Work"}))
                .send()
                .await?
                .error_for_status()?
                .json::<Value>()
                .await?;
            ensure!(renamed["hostCount"] == 1 && renamed["name"] == "Work");
            let catalog = http
                .get(&settings)
                .header("cookie", &cookie)
                .send()
                .await?
                .error_for_status()?
                .json::<Value>()
                .await?;
            ensure!(catalog["groups"][0] == renamed && catalog["hosts"][0]["groupId"] == gid);
            ensure!(
                catalog["machines"][0]["os"] == "linux"
                    && catalog["machines"][0]["distro"] == "ubuntu"
                    && catalog["machines"][0].get("token").is_none()
            );
            let foreign_catalog = http
                .get(&settings)
                .header("cookie", &foreign_cookie)
                .send()
                .await?
                .error_for_status()?
                .json::<Value>()
                .await?;
            ensure!(foreign_catalog["groups"] == json!([]));
            http.delete(&group_url)
                .header("cookie", &cookie)
                .send()
                .await?
                .error_for_status()?;
            let after = vault::row(&app, owner, ObjectId::parse_str(&profile)?)
                .await
                .map_err(|e| anyhow!("{}", e.detail))?
                .unwrap();
            ensure!(
                before == after,
                "moving and deleting SSH folders changed a profile"
            );
            let mut rotated = req.clone();
            rotated["requestId"] = json!(Uuid::new_v4());
            rotated["workspaceId"] = json!(Uuid::new_v4());
            rotated["trustedFingerprint"] = json!("SHA256:incorrect");
            let mismatch = create(&rotated).await?;
            ensure!(mismatch.status() == StatusCode::CONFLICT);
            let info = mismatch.json::<Value>().await?;
            ensure!(info["detail"]["previousFingerprint"] == info["detail"]["fingerprint"]);
        }
        let socket = || {
            let mut r = format!("ws://{addr}/api/ssh-sessions/{session}/stream")
                .into_client_request()
                .unwrap();
            r.headers_mut().insert("cookie", cookie.parse().unwrap());
            connect_async(r)
        };
        let (mut viewer, _) = socket().await?;
        ensure!(matches!(viewer.next().await, Some(Ok(Message::Text(_)))));
        viewer
            .send(Message::Binary(
                b"export PH_TERM_PROOF=survived; echo FIRST_READY\n"
                    .to_vec()
                    .into(),
            ))
            .await?;
        tokio::time::sleep(Duration::from_millis(150)).await;
        viewer.close(None).await?;
        let (mut next, _) = socket().await?;
        next.send(Message::Binary(
            b"printf 'SHELL:%s\\n' \"$PH_TERM_PROOF\"\n".to_vec().into(),
        ))
        .await?;
        let buffer = tokio::time::timeout(Duration::from_secs(5), async {
            let mut data = Vec::new();
            while let Some(Ok(msg)) = next.next().await {
                if let Message::Binary(bytes) = msg {
                    data.extend(bytes);
                    if String::from_utf8_lossy(&data).contains("SHELL:survived") {
                        break;
                    }
                }
            }
            data
        })
        .await?;
        ensure!(
            String::from_utf8_lossy(&buffer).contains("EARLY_SHELL_BANNER")
                && String::from_utf8_lossy(&buffer).contains("FIRST_READY")
                && String::from_utf8_lossy(&buffer).contains("SHELL:survived")
        );
        let last_guest = share_tests::exercise(
            &app,
            &http, &base, session, &cookie, &foreign_cookie, &password,
            method == "password", &mut next,
        ).await?;
        {
            let expected_code = if method == "password" {
                next.send(Message::Binary(b"exit\n".to_vec().into()))
                    .await?;
                1000
            } else if method == "key" {
                disconnect.send(())?;
                1011
            } else {
                http.delete(format!("{settings}/{profile}"))
                    .header("cookie", &cookie)
                    .send()
                    .await?
                    .error_for_status()?;
                1008
            };
            let close = tokio::time::timeout(Duration::from_secs(5), async {
                while let Some(Ok(message)) = next.next().await {
                    if let Message::Close(frame) = message {
                        return frame;
                    }
                }
                None
            })
            .await.with_context(|| format!("waiting for {method} session close"))?
            .context("remote exit did not send a close frame")?;
            ensure!(
                u16::from(close.code) == expected_code,
                "unexpected exit code {:?}",
                close.code
            );
            if method == "key" && std::env::var("PORTHUB_TERMINAL_REDIS_URL").is_ok() {
                // Transport interruption is recoverable; explicit owner close retires its durable grant.
                http.delete(format!("{sessions}/{session}")).header("cookie", &cookie).send().await?.error_for_status()?;
            }
            last_guest.expect_closed(&http).await?;
            let listed = http
                .get(&sessions)
                .header("cookie", &cookie)
                .send()
                .await?
                .json::<Value>()
                .await?;
            ensure!(!listed["sessions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s["id"] == session));
        }
        if method == "password" {
            let old = create(&req).await?.error_for_status()?.json::<Value>().await?;
            let mut changed = c.clone();
            changed["password"] = json!("invalid");
            http.put(format!("{settings}/{profile}")).header("cookie",&cookie).json(&changed)
                .send().await?.error_for_status()?;
            ensure!(
                create(&same_workspace).await?.status() == StatusCode::FORBIDDEN,
                "stale workspace reused an SSH profile with superseded credentials"
            );
            http.delete(format!("{sessions}/{}",old["id"].as_str().unwrap()))
                .header("cookie",&cookie).send().await?.error_for_status()?;
        }
        http.delete(format!("{sessions}/{session}"))
            .header("cookie", &cookie)
            .send()
            .await?
            .error_for_status()?;
    }
    Ok(())
}

#[path = "route_tests.rs"]
mod route_tests;
#[path = "share_tests.rs"]
mod share_tests;

async fn virtual_catalog_fixture(
    app: &Arc<App>,
    owner: ObjectId,
    provider: ObjectId,
    http: &reqwest::Client,
    settings: &str,
    cookie: &str,
    foreign_cookie: &str,
    password: &str,
    expected_offer: &std::sync::Mutex<Option<String>>,
) -> Result<()> {
    let child = ObjectId::new();
    let child_key = format!("{owner}:{child}");
    let provider_key = format!("{owner}:{provider}");
    let name = "office-edge";
    let lan = "192.168.50.80";
    let ip = "10.203.11.120";
    let machines = app.collection("machines");
    let peers = app.collection("private_peers");
    machines.insert_many([
        doc!{"_id":child,"user_id":owner,"name":name,"kind":"virtual_host","enabled":true,"virtual_parent":provider,"target_ip":lan},
        doc!{"_id":ObjectId::new(),"user_id":owner,"name":name,"enabled":false},
    ]).await?;
    peers.insert_many([
        doc!{"_id":&provider_key,"owner_id":owner,"workspace_id":owner,"machine_id":provider,"enabled":true,"credential_hash":"provider-key","virtual_host_provider":true},
        doc!{"_id":&child_key,"owner_id":owner,"workspace_id":owner,"machine_id":child,"enabled":true,"kind":"virtual_host","virtual_parent":provider,"virtual_published":true,"target_ip":lan,"hostname":name,"ip":ip,"parent_generation":mongodb::bson::Bson::Null,"enrollment_generation":"child-gen"},
    ]).await?;
    let fetch = |auth: &str| http.get(settings).header("cookie", auth).send();
    let listed = fetch(cookie)
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    let children: Vec<_> = listed["machines"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["name"] == name)
        .collect();
    ensure!(
        children.len() == 1
            && children[0]["id"] == child.to_hex()
            && children[0]["kind"] == "virtual_host"
    );
    let dns = format!("{name}.phub");
    ensure!(children[0]["privateAddresses"] == json!([dns, ip]));
    let foreign = fetch(foreign_cookie)
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    ensure!(!foreign["machines"]
        .as_array()
        .unwrap()
        .iter()
        .any(|row| row["id"] == child.to_hex()));
    let mut profile = json!({"name":name,"host":lan,"machineId":child.to_hex(),"username":"u","port":22,"method":"password","password":"fixture"});
    let post =
        |auth: &str, data: &Value| http.post(settings).header("cookie", auth).json(data).send();
    ensure!(post(cookie, &profile).await?.status() == StatusCode::BAD_REQUEST);
    profile["host"] = json!(dns);
    ensure!(post(foreign_cookie, &profile).await?.status() == StatusCode::NOT_FOUND);
    let saved = post(cookie, &profile)
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    ensure!(saved["machineId"] == child.to_hex());
    ensure!(virtuals::binding(app, owner, child).await.is_err());
    peers
        .update_one(
            doc! {"_id":&provider_key},
            doc! {"$set":{"last_seen_at":mongodb::bson::DateTime::now()}},
        )
        .await?;
    peers
        .update_one(
            doc! {"_id":&child_key},
            doc! {"$set":{"parent_hash":"provider-key","credential_hash":"child-key"}},
        )
        .await?;
    let b = virtuals::binding(app, owner, child)
        .await
        .map_err(api_error)?;
    ensure!(
        b.child == child
            && b.provider == provider
            && b.generation == "child-gen"
            && b.target.to_string() == lan
    );
    profile["username"] = json!("fixture");
    profile["password"] = json!(password);
    profile["port"] = json!(2207);
    let test = |request: Value| {
        http.post(format!("{settings}/test"))
            .header("cookie", cookie)
            .json(&request)
            .send()
    };
    ensure!(test(json!({"profile":profile})).await?.status() == StatusCode::CONFLICT);
    machines
        .update_one(
            doc! {"_id":provider},
            doc! {"$set":{"ssh_virtual_host_capable":true}},
        )
        .await?;
    let revision = crate::registered_ssh_transport::assignment_revision(&b.generation, b.target);
    *expected_offer.lock().unwrap() = Some(format!("2207/{revision}/{owner}:{child}"));
    let first = test(json!({"profile":profile})).await?;
    ensure!(first.status() == StatusCode::CONFLICT);
    let challenge = first.json::<Value>().await?["detail"].clone();
    ensure!(
        challenge["code"] == "host_key_confirmation_required"
            && challenge["machineId"] == child.to_hex()
    );
    let confirm = json!({"position":0,"host":dns,"port":2207,"machineId":child.to_hex(),"fingerprint":challenge["fingerprint"]});
    ensure!(
        test(json!({"profile":profile,"confirmations":[confirm]}))
            .await?
            .error_for_status()?
            .json::<Value>()
            .await?["ok"]
            == true
    );
    machines
        .update_one(
            doc! {"_id":provider},
            doc! {"$set":{"ssh_terminal_state":"disabled"}},
        )
        .await?;
    ensure!(virtuals::binding(app, owner, child).await.is_err());
    machines
        .update_one(
            doc! {"_id":provider},
            doc! {"$set":{"ssh_terminal_state":"ready"}},
        )
        .await?;
    peers
        .update_one(
            doc! {"_id":&child_key},
            doc! {"$set":{"virtual_deleting":true}},
        )
        .await?;
    ensure!(virtuals::binding(app, owner, child).await.is_err());
    let hidden = fetch(cookie)
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    ensure!(!hidden["machines"]
        .as_array()
        .unwrap()
        .iter()
        .any(|row| row["id"] == child.to_hex()));
    http.delete(format!("{settings}/{}", saved["id"].as_str().unwrap()))
        .header("cookie", cookie)
        .send()
        .await?
        .error_for_status()?;
    Ok(())
}

async fn forget_credentials_fixture(
    app: &Arc<App>,
    owner: ObjectId,
    http: &reqwest::Client,
    settings: &str,
    cookie: &str,
    foreign_cookie: &str,
) -> Result<()> {
    let profile = json!({"name":"forget fixture","host":"example.invalid","port":22,"username":"u","method":"password","password":"test","terminalTheme":"amber","jumpHosts":[{"host":"jump.invalid","port":22,"username":"j","method":"password","password":"hop-secret"}]});
    let saved = http
        .post(settings)
        .header("cookie", cookie)
        .json(&profile)
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    ensure!(saved["hasCredentials"] == true);
    let id = ObjectId::parse_str(saved["id"].as_str().unwrap())?;
    let address = format!("{settings}/{}", id.to_hex());
    let forget = |auth: &str| {
        http.delete(format!("{address}/credentials"))
            .header("cookie", auth)
            .send()
    };
    ensure!(forget(foreign_cookie).await?.status() == StatusCode::NOT_FOUND);
    let original = vault::row(app, owner, id)
        .await
        .map_err(api_error)?
        .unwrap();
    let forgotten = forget(cookie)
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    ensure!(
        forgotten["username"] == ""
            && forgotten["hasCredentials"] == false
            && forgotten["terminalTheme"] == "amber"
            && forgotten["host"] == "example.invalid"
    );
    let after = vault::row(app, owner, id)
        .await
        .map_err(api_error)?
        .unwrap();
    ensure!(!after.contains_key("sealed") && !after.contains_key("username"));
    ensure!(
        after.get("hops") == original.get("hops")
            && after.get("revision") == original.get("revision")
    );
    ensure!(
        matches!(vault::resolve(app,owner,id,after).await,Err(e) if e.status==StatusCode::BAD_REQUEST)
    );
    ensure!(forget(cookie).await?.status().is_success());
    let restored = http
        .put(&address)
        .header("cookie", cookie)
        .json(&profile)
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    ensure!(restored["hasCredentials"] == true && restored["username"] == "u");
    http.delete(&address)
        .header("cookie", cookie)
        .send()
        .await?
        .error_for_status()?;
    Ok(())
}
