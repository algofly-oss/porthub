//! A real registered first hop, a second jump reached only through that hop,
//! and a target resolved exclusively by the second jump. No host sshd changes.
use super::*;
use std::{
    net::SocketAddr,
    sync::atomic::{AtomicUsize, Ordering},
};
use tokio::{
    net::{TcpListener, TcpStream},
    task::JoinSet,
};

#[derive(Clone)]
struct Jump {
    password: String,
    expected_host: &'static str,
    target: SocketAddr,
    channels: Arc<AtomicUsize>,
}
impl server::Handler for Jump {
    type Error = anyhow::Error;
    async fn auth_password(&mut self, user: &str, pw: &str) -> Result<Auth> {
        Ok(if user == "jump-user" && pw == self.password {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }
    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host: &str,
        port: u32,
        _: &str,
        _: u32,
        reply: server::ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<()> {
        if host != self.expected_host || port != u32::from(self.target.port()) {
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }
        let mut socket = TcpStream::connect(self.target).await?;
        self.channels.fetch_add(1, Ordering::Relaxed);
        reply.accept().await;
        tokio::spawn(async move {
            let _ = tokio::io::copy_bidirectional(&mut channel.into_stream(), &mut socket).await;
        });
        Ok(())
    }
}
fn config(dir: &FsPath, name: &str) -> Result<Arc<server::Config>> {
    Ok(Arc::new(server::Config {
        keys: vec![PrivateKey::from_openssh(keypair(dir, name)?)?],
        auth_rejection_time: Duration::from_millis(10),
        ..Default::default()
    }))
}
fn listen<H: server::Handler<Error = anyhow::Error> + Send + 'static>(
    listener: TcpListener,
    cfg: Arc<server::Config>,
    handler: impl Fn() -> H + Send + 'static,
) -> AbortOnDropHandle<Result<()>> {
    AbortOnDropHandle::new(tokio::spawn(async move {
        let mut jobs = JoinSet::new();
        loop {
            while jobs.try_join_next().is_some() {}
            let (s, _) = listener.accept().await?;
            let cfg = cfg.clone();
            let handler = handler();
            jobs.spawn(async move { server::run_stream(cfg, s, handler).await?.await });
        }
    }))
}
async fn reverse_agent(
    app: Arc<App>,
    id: ObjectId,
    token: String,
    addr: SocketAddr,
    sshd: SocketAddr,
) -> Result<()> {
    let id = id.to_hex();
    let mut jobs = JoinSet::new();
    loop {
        while jobs.try_join_next().is_some() {}
        let mut h = HeaderMap::new();
        app.ssh_transport.deliver(&id, &mut h);
        if let Some(v) = h.get(crate::registered_ssh_transport::HEADER) {
            let (ticket, port) = v.to_str()?.split_once('/').context("missing ticket port")?;
            ensure!(port.parse::<u16>()? == sshd.port());
            let mut req =
                format!("ws://{addr}/api/machines/client/ssh/{ticket}").into_client_request()?;
            req.headers_mut()
                .insert("authorization", format!("Bearer {token}").parse()?);
            req.headers_mut()
                .insert("x-porthub-machine-id", id.parse()?);
            jobs.spawn(async move {
                let (s, _) = connect_async(req).await?;
                let (mut tx, mut rx) = s.split();
                let socket = TcpStream::connect(sshd).await?;
                let (mut reader, mut writer) = socket.into_split();
                let down = async {
                    while let Some(Ok(Message::Binary(b))) = rx.next().await {
                        writer.write_all(&b).await?;
                    }
                    anyhow::Ok(())
                };
                let up = async {
                    let mut data = [0; 16384];
                    loop {
                        let n = reader.read(&mut data).await?;
                        if n == 0 {
                            return anyhow::Ok(());
                        }
                        tx.send(Message::Binary(data[..n].to_vec().into())).await?;
                    }
                };
                tokio::select! {r=down=>r,r=up=>r}
            });
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}
async fn shell_after_refresh(
    addr: SocketAddr,
    cookie: &str,
    session: &str,
    marker: &str,
) -> Result<()> {
    let socket = || -> Result<_> {
        let mut r =
            format!("ws://{addr}/api/ssh-sessions/{session}/stream").into_client_request()?;
        r.headers_mut().insert("cookie", cookie.parse()?);
        Ok(connect_async(r))
    };
    let (mut tab, _) = socket()?.await?;
    tab.send(Message::Binary(
        format!("export PROOF={marker}; printf 'R%sY\\n' EAD\n")
            .into_bytes()
            .into(),
    ))
    .await?;
    read_until(&mut tab, "READY").await?;
    tab.close(None).await?;
    let (mut refreshed, _) = socket()?.await?;
    refreshed
        .send(Message::Binary(
            b"printf 'resumed=%s\\n' \"$PROOF\"\n".to_vec().into(),
        ))
        .await?;
    read_until(&mut refreshed, &format!("resumed={marker}")).await?;
    refreshed.close(None).await?;
    Ok(())
}
async fn read_until(
    ws: &mut tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>,
    marker: &str,
) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(8), async {
        let mut history = Vec::new();
        while let Some(m) = ws.next().await {
            if let Message::Binary(b) = m? {
                history.extend(b);
                ensure!(history.len() < 65536);
                if String::from_utf8_lossy(&history).contains(marker) {
                    return Ok(());
                }
            }
        }
        anyhow::bail!("terminal closed before expected output")
    })
    .await?
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires the isolated Mongo fixture and ssh-keygen"]
async fn registered_jump_inline_jump_and_custom_destination_keep_the_same_shell() -> Result<()> {
    let db = mongodb::Client::with_uri_str(std::env::var("PORTHUB_TEST_MONGO_URI")?)
        .await?
        .database(&format!("ph_ssh_route_{}", Uuid::new_v4().simple()));
    let dir = tempfile::tempdir()?;
    let app = Arc::new(App::new(
        crate::config::Config {
            machine_online_ttl_millis: 600000,
            gateway_public_ip: std::env::var("PORTHUB_TEST_SSH_BIND_IP").ok(),
            ..Default::default()
        },
        db.clone(),
    ));
    app.forward_keys
        .set(porthub_forward_ssh::Master::open(
            &dir.path().join("master"),
        )?)
        .map_err(|_| anyhow!("unexpected active SSH vault key"))?;
    let result =
        tokio::time::timeout(Duration::from_secs(100), exercise_route(app, dir.path())).await;
    db.drop().await?;
    result?
}
async fn exercise_route(app: Arc<App>, dir: &FsPath) -> Result<()> {
    let owner = ObjectId::new();
    let machine = ObjectId::new();
    let session_token = Uuid::new_v4().to_string();
    let machine_token = Uuid::new_v4().to_string();
    app.collection("users")
        .insert_one(doc! {"_id":owner})
        .await?;
    app.collection("user_sessions")
        .insert_one(doc! {"_id":&session_token,"user_id":owner.to_hex()})
        .await?;
    app.collection("machines").insert_one(doc!{"_id":machine,"user_id":owner,"name":"Outer jump","token":&machine_token,"last_seen_at":mongodb::bson::DateTime::now(),"ssh_terminal_state":"ready"}).await?;

    let bind_ip = app
        .config
        .gateway_public_ip
        .as_deref()
        .unwrap_or("127.0.0.1");
    let endpoint = TcpListener::bind((bind_ip, 0)).await?;
    let destination = endpoint.local_addr()?;
    let endpoint_password = Uuid::new_v4().to_string();
    let pem = keypair(dir, "user")?;
    let user_key = PrivateKey::from_openssh(&pem)?.public_key().clone();
    keypair(dir, "ca")?;
    ensure!(std::process::Command::new("ssh-keygen")
        .current_dir(dir)
        .args(["-q", "-s", "ca", "-I", "fixture", "-n", "fixture", "user.pub"])
        .status()?
        .success());
    let cert_pem = std::fs::read_to_string(dir.join("user-cert.pub"))?;
    let cert = Certificate::from_openssh(cert_pem.trim())?;
    let password = endpoint_password.clone();
    let temp = dir.to_owned();
    let _target = listen(endpoint, config(dir, "endpoint")?, move || Server {
        password: password.clone(),
        key: user_key.clone(),
        cert: cert.clone(),
        channel: None,
        dir: temp.clone(),
    });
    let middle = TcpListener::bind("127.0.0.1:0").await?;
    let midpoint = middle.local_addr()?;
    let first = TcpListener::bind("127.0.0.1:0").await?;
    let entry = first.local_addr()?;
    let a = Jump {
        password: Uuid::new_v4().to_string(),
        expected_host: "hidden-intermediate.invalid",
        target: midpoint,
        channels: Default::default(),
    };
    let b = Jump {
        password: Uuid::new_v4().to_string(),
        expected_host: "hidden-destination.invalid",
        target: destination,
        channels: Default::default(),
    };
    let first_handler = a.clone();
    let second_handler = b.clone();
    let _first = listen(first, config(dir, "entry")?, move || first_handler.clone());
    let _middle = listen(middle, config(dir, "intermediate")?, move || {
        second_handler.clone()
    });
    let api = TcpListener::bind("127.0.0.1:0").await?;
    let addr = api.local_addr()?;
    let routes = router()
        .merge(crate::registered_ssh_transport::router())
        .with_state(app.clone());
    let _api = AbortOnDropHandle::new(tokio::spawn(async move { axum::serve(api, routes).await }));
    let _agent = AbortOnDropHandle::new(tokio::spawn(reverse_agent(
        app.clone(),
        machine,
        machine_token,
        addr,
        entry,
    )));
    let base = format!("http://{addr}/api");
    let cookie = format!("{}={session_token}", app.config.session_cookie);
    let http = reqwest::Client::new();
    let add = |profile: Value| {
        let req = http
            .post(format!("{base}/ssh-hosts"))
            .header("cookie", &cookie)
            .json(&profile);
        async move {
            let r = req.send().await?;
            let status = r.status();
            let v = r.json::<Value>().await?;
            ensure!(
                status.is_success(),
                "profile creation failed: {status} {}",
                v["detail"]
            );
            let id = v
                .get("host")
                .and_then(|h| h.get("id"))
                .or_else(|| v.get("id"))
                .and_then(Value::as_str)
                .context("missing SSH profile id")?;
            anyhow::Ok(id.to_owned())
        }
    };
    if let Some(ip) = &app.config.gateway_public_ip {
        let filter = doc! {"_id":machine,"user_id":owner};
        app.collection("machines")
            .update_one(
                filter.clone(),
                doc! {"$set":{"ssh_terminal_state":"upgrade_required","local_ip":ip}},
            )
            .await?;
        let mapping=app.collection("connections").insert_one(doc!{"user_id":owner,"machine_id":machine,"enabled":true,"internal_ip":"127.0.0.1","internal_port":22,"external_port":i32::from(destination.port())}).await?;
        for (target, port) in [(ip.as_str(), destination.port()), ("legacy.phub", 22)] {
            let profile = json!({"name":"Legacy","host":target,"port":port,"machineId":machine.to_hex(),"username":"fixture","method":"password","password":endpoint_password});
            let probe = |c: Vec<Value>| {
                http.post(format!("{base}/ssh-hosts/test"))
                    .header("cookie", &cookie)
                    .json(&json!({"profile":profile,"confirmations":c}))
                    .send()
            };
            let challenge = probe(vec![]).await?;
            ensure!(challenge.status() == StatusCode::CONFLICT);
            let d = challenge.json::<Value>().await?["detail"].clone();
            ensure!(d["reachableAddress"] == destination.to_string());
            let accepted = json!({"position":0,"host":target,"machineId":machine.to_hex(),"port":port,"fingerprint":d["fingerprint"]});
            ensure!(
                probe(vec![accepted.clone()])
                    .await?
                    .error_for_status()?
                    .json::<Value>()
                    .await?["ok"]
                    == true
            );
            app.collection("machines")
                .update_one(
                    filter.clone(),
                    doc! {"$set":{"ssh_terminal_state":"disabled"}},
                )
                .await?;
            ensure!(probe(vec![accepted]).await?.status() == StatusCode::FORBIDDEN);
            app.collection("machines")
                .update_one(
                    filter.clone(),
                    doc! {"$set":{"ssh_terminal_state":"upgrade_required"}},
                )
                .await?;
        }
        app.collection("connections")
            .update_one(
                doc! {"_id":mapping.inserted_id},
                doc! {"$set":{"public_access":{"pin":true}}},
            )
            .await?;
        let routes = super::super::legacy::candidates(&app, owner, machine, "legacy.phub", 22)
            .await
            .map_err(api_error)?;
        ensure!(routes.unwrap().is_empty());
        app.collection("machines")
            .update_one(filter, doc! {"$set":{"ssh_terminal_state":"ready"}})
            .await?;
    }
    let jump=add(json!({"name":"Registered jump","host":"jump-fixture.phub","port":entry.port(),"machineId":machine.to_hex(),"username":"jump-user","method":"password","password":a.password})).await?;
    for method in ["password", "key", "certificate"] {
        let mut target = json!({"name":format!("Target {method}"),"host":b.expected_host,"port":destination.port(),"username":"fixture","method":method,"jumpHostId":jump,"jumpHosts":[{"host":a.expected_host,"port":midpoint.port(),"username":"jump-user","method":"password","password":b.password}]});
        if method == "password" {
            target["password"] = json!(endpoint_password);
        } else {
            target["privateKey"] = json!(pem);
            if method == "certificate" {
                target["certificate"] = json!(cert_pem);
            }
        }
        if method == "password" {
            let mut confirmations = Vec::new();
            for position in 0..=3 {
                let response = http
                    .post(format!("{base}/ssh-hosts/test"))
                    .header("cookie", &cookie)
                    .json(&json!({"profile":target,"confirmations":confirmations}))
                    .send()
                    .await?;
                if position == 3 {
                    ensure!(response.error_for_status()?.json::<Value>().await?["ok"] == true);
                    break;
                }
                ensure!(response.status() == StatusCode::CONFLICT);
                let d = response.json::<Value>().await?["detail"].clone();
                ensure!(d["position"] == position && d["code"] == "host_key_confirmation_required");
                confirmations.push(json!({"host":d["host"],"port":d["port"],"machineId":d["machineId"],"position":position,"fingerprint":d["fingerprint"]}));
            }
        }
        let id = add(target).await?;
        let mut request = json!({"hostId":id,"requestId":Uuid::new_v4(),"cols":90,"rows":24});
        let mut seen = Vec::new();
        let mut session = None;
        for _ in 0..4 {
            let response = http
                .post(format!("{base}/ssh-sessions"))
                .header("cookie", &cookie)
                .json(&request)
                .send()
                .await?;
            let status = response.status();
            let v = response.json::<Value>().await?;
            if status.is_success() {
                session = v["id"].as_str().map(str::to_owned);
                break;
            }
            ensure!(
                status == StatusCode::CONFLICT
                    && v["detail"]["code"] == "host_key_confirmation_required",
                "unexpected {method} session response: {status} {}",
                v["detail"]
            );
            let d = &v["detail"];
            seen.push((d["hostId"].clone(), d["hopIndex"].clone()));
            request["trustedFingerprint"] = d["fingerprint"].clone();
            request["trustedHostId"] = d["hostId"].clone();
            request["trustedHopIndex"] = d["hopIndex"].clone();
        }
        let session = session.context("SSH route did not establish after trusting each hop")?;
        let mut expected = vec![(json!(id), json!(0)), (json!(id), Value::Null)];
        if method == "password" {
            expected.insert(0, (json!(jump), Value::Null));
        }
        ensure!(seen == expected, "wrong identity challenges: {seen:?}");
        shell_after_refresh(addr, &cookie, &session, &format!("jump-{method}")).await?;
        http.delete(format!("{base}/ssh-sessions/{session}"))
            .header("cookie", &cookie)
            .send()
            .await?
            .error_for_status()?;
    }
    ensure!(a.channels.load(Ordering::Relaxed) >= 3 && b.channels.load(Ordering::Relaxed) >= 3);
    Ok(())
}
