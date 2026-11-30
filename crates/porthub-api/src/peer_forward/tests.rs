use super::*;
use anyhow::{Context, Result};
use mongodb::bson::doc;
use porthub_agent::{
    control::Control,
    features::Policy,
    service::{Layout, Spec},
};
use serde_json::json;
use std::{future::IntoFuture, os::unix::fs::PermissionsExt, process::Stdio};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};

fn free_port() -> Result<u16> {
    Ok(std::net::TcpListener::bind("127.0.0.1:0")?
        .local_addr()?
        .port())
}

#[tokio::test]
#[ignore = "requires isolated Mongo and PORTHUB_TEST_AGENT binary"]
async fn cli_both_directions_enforce_policy_and_release_loopback_listeners() -> Result<()> {
    let binary = std::env::var("PORTHUB_TEST_AGENT")?;
    let db = mongodb::Client::with_uri_str(std::env::var("PORTHUB_TEST_MONGO_URI")?)
        .await?
        .database(&format!("porthub_forward_{}", Uuid::new_v4().simple()));
    let app = Arc::new(App::new(Default::default(), db.clone()));
    let exercise = async {
        let (owner, source, target, foreign, group, book) = (
            ObjectId::new(),
            ObjectId::new(),
            ObjectId::new(),
            ObjectId::new(),
            ObjectId::new(),
            ObjectId::new(),
        );
        for (id, name, token) in [
            (source, "client", "client-fixture"),
            (target, "condor", "peer-fixture"),
            (foreign, "other", "other-fixture"),
        ] {
            app.collection("machines")
                .insert_one(
                    doc! {"_id":id,"user_id":owner,"name":name,"enabled":true,"token":token},
                )
                .await?;
            app.collection("private_peers").insert_one(doc!{"_id":format!("{owner}:{id}"),"workspace_id":owner,"owner_id":owner,"machine_id":id,"enabled":true,"hostname":name}).await?;
        }
        app.collection("machine_groups")
            .insert_one(doc! {"_id":group,"user_id":owner})
            .await?;
        app.collection("access_rulebooks").insert_one(doc!{"_id":book,"user_id":owner,"group_id":group,"enabled":true,"rules":[{"id":"forward-test","name":"Fixture forward","enabled":true,"sources":[{"kind":"machine","id":source.to_hex()}],"destinations":[{"kind":"machine","id":target.to_hex()}],"protocol":"tcp","ports":"*","bidirectional":true}]}).await?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let base = format!("http://{}", listener.local_addr()?);
        let _server = AbortOnDropHandle::new(tokio::spawn(
            axum::serve(listener, router().with_state(app.clone())).into_future(),
        ));
        let profile = |id: ObjectId, token: &str| -> Result<porthub_agent::profile::Profile> {
            Ok(serde_json::from_value(
                json!({"server":base,"machine_id":id.to_hex(),"token":token,"allow_insecure_http_for_tests":true}),
            )?)
        };
        let source_control = Arc::new(Control::new(profile(source, "client-fixture")?)?);
        let target_control = Arc::new(Control::new(profile(target, "peer-fixture")?)?);
        let root = tempfile::Builder::new()
            .prefix(".ph-fwd-")
            .tempdir_in(std::env::var("HOME")?)?;
        let config = root.path().join("config");
        let layout = Layout {
            user: true,
            state: config.join("porthub/native"),
            releases: root.path().join("releases"),
            units: config.join("systemd/user"),
        };
        std::fs::create_dir_all(&layout.state)?;
        std::fs::set_permissions(&layout.state, std::fs::Permissions::from_mode(0o700))?;
        let id = porthub_agent::service::identity(source_control.profile());
        let path = layout.state.join(format!("{id}.json"));
        porthub_agent::profile::write_private(
            &path,
            &serde_json::to_vec(source_control.profile())?,
            false,
        )?;
        let service = format!("porthub-{}", &id[..24]);
        let spec = Spec {
            user: true,
            identity: id.clone(),
            service: service.clone(),
            profile: path.clone(),
            executable: layout.releases.join("a".repeat(64)).join("porthub"),
            unit: layout.units.join(format!("{service}.service")),
            cli: None,
        };
        porthub_agent::profile::write_private(
            &layout.state.join(format!("{id}.service.json")),
            &serde_json::to_vec(&spec)?,
            false,
        )?;
        let status = layout.state.with_file_name("status");
        std::fs::create_dir_all(&status)?;
        std::fs::set_permissions(&status, std::fs::Permissions::from_mode(0o755))?;
        let record = status.join(format!("{id}.json"));
        std::fs::write(
            &record,
            serde_json::to_vec(
                &json!({"format_version":1,"id":id,"machine_id":source.to_hex(),"email":"fixture@example.invalid","gateway":base,"private":false,"enabled":true,"active":true,"state":"connected","agent_version":"test","ports":0,"route":"gateway","updated_at":1,"strategy":"auto","strategy_override":false}),
            )?,
        )?;
        std::fs::set_permissions(&record, std::fs::Permissions::from_mode(0o644))?;
        let stop = CancellationToken::new();
        let _stop = stop.clone().drop_guard();
        let _broker = porthub_agent::exposure_broker::start_registered(
            &path,
            source_control,
            stop.clone(),
            &layout,
        )?;
        let (policy, policy_rx) = tokio::sync::watch::channel(Policy::default());
        let worker_app = app.clone();
        let worker_stop = stop.clone();
        let _offers = AbortOnDropHandle::new(tokio::spawn(async move {
            let mut workers = porthub_agent::forward::Receiver::new();
            loop {
                let mut headers = HeaderMap::new();
                worker_app
                    .peer_forwards
                    .deliver(&target.to_hex(), &mut headers);
                let reply = porthub_agent::control::Reply {
                    authenticated_tls: false,
                    status: reqwest::StatusCode::OK,
                    headers,
                    bytes: Vec::new(),
                };
                workers.offer(&reply, &target_control, &policy_rx, &worker_stop);
                tokio::select! {_=worker_stop.cancelled()=>break,_=tokio::time::sleep(Duration::from_millis(10))=>{}}
            }
        }));
        for mode in 0..4 {
            let reverse = mode != 0;
            let echo = TcpListener::bind("127.0.0.1:0").await?;
            let destination = echo.local_addr()?.port();
            let listen = free_port()?;
            let _echo = AbortOnDropHandle::new(tokio::spawn(async move {
                loop {
                    let (mut socket, _) = echo.accept().await?;
                    tokio::spawn(async move {
                        let mut bytes = Vec::new();
                        socket.read_to_end(&mut bytes).await?;
                        socket.write_all(&bytes).await?;
                        anyhow::Ok(())
                    });
                }
                #[allow(unreachable_code)]
                anyhow::Ok(())
            }));
            let (listen_endpoint, connect_endpoint) = if reverse {
                (
                    if mode == 1 { format!("condor/0.0.0.0:{listen}") } else { format!("condor:{listen}") },
                    format!("localhost:{destination}"),
                )
            } else {
                (
                    format!("0.0.0.0:{listen}"),
                    format!("condor/127.0.0.1:{destination}"),
                )
            };
            let mut cli = tokio::process::Command::new(&binary)
                .args(["forward", &listen_endpoint, &connect_endpoint, "--user"])
                .env("XDG_CONFIG_HOME", &config)
                .env("XDG_DATA_HOME", root.path().join("data"))
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn()?;
            let mut line = String::new();
            tokio::time::timeout(
                Duration::from_secs(15),
                BufReader::new(cli.stdout.take().unwrap()).read_line(&mut line),
            )
            .await??;
            if !line.contains("Forward ready") {
                let output = cli.wait_with_output().await?;
                anyhow::bail!("CLI failed: {}", String::from_utf8_lossy(&output.stderr));
            }
            assert!(line.contains(if reverse { "remote listener" } else { "local listener" }));
            // Actual CLI -> authenticated local broker -> gateway -> receiving
            // agent, with destinations listening only on 127.0.0.1.
            let mut clients = tokio::task::JoinSet::new();
            for n in 0..3u8 {
                clients.spawn(async move {
                    let mut connection =
                        TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, listen)).await?;
                    let payload = vec![n; 2 * 1024 * 1024];
                    connection.write_all(&payload).await?;
                    connection.shutdown().await?;
                    let mut reply = Vec::new();
                    connection.read_to_end(&mut reply).await?;
                    assert_eq!(reply, payload);
                    anyhow::Ok(())
                });
            }
            while let Some(result) =
                tokio::time::timeout(Duration::from_secs(15), clients.join_next()).await?
            {
                result??;
            }
            match mode {
                2 => {
                    app.collection("access_rulebooks")
                        .update_one(doc! {"_id":book}, doc! {"$set":{"enabled":false}})
                        .await?;
                }
                3 => {
                    policy.send_replace(serde_json::from_value(
                        json!({"disabled":{"private-network":true}}),
                    )?);
                }
                _ => {
                    assert!(std::process::Command::new("kill")
                        .args(["-INT", &cli.id().context("CLI PID")?.to_string()])
                        .status()?
                        .success());
                }
            }
            tokio::time::timeout(Duration::from_secs(10), cli.wait()).await??;
            tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    if TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, listen))
                        .await
                        .is_ok()
                    {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await?;
            if mode == 2 {
                app.collection("access_rulebooks")
                    .update_one(doc! {"_id":book}, doc! {"$set":{"enabled":true}})
                    .await?;
            }
        }
        // A different enrolled machine gets no permission from knowing a name.
        let url=format!("{}/api/machines/client/forwards?peer=condor&listen_on_peer=false&address=127.0.0.1:22&local_port=8080",base.replace("http://","ws://"));
        let mut request = url.into_client_request()?;
        request
            .headers_mut()
            .insert("x-porthub-machine-id", foreign.to_hex().parse()?);
        request
            .headers_mut()
            .insert("authorization", "Bearer other-fixture".parse()?);
        let denied = tokio_tungstenite::connect_async(request).await;
        assert!(
            matches!(denied,Err(tokio_tungstenite::tungstenite::Error::Http(ref r)) if r.status()==StatusCode::FORBIDDEN)
        );
        assert!(app.peer_forwards.0.lock().unwrap().is_empty());
        Ok::<_, anyhow::Error>(())
    };
    let result = tokio::time::timeout(Duration::from_secs(90), exercise).await;
    db.drop().await?;
    result??;
    Ok(())
}
