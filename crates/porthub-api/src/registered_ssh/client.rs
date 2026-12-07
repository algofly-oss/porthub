use super::*;
use russh::{
    client,
    keys::{HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate},
    ChannelMsg,
};
use std::{sync::Mutex, time::Duration};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
pub(super) struct Verify {
    expected: Option<String>,
    seen: Arc<Mutex<Option<(String, String)>>>,
}
impl client::Handler for Verify {
    type Error = russh::Error;
    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let key = key.public_key();
        let fp = key.fingerprint(HashAlg::Sha256).to_string();
        let ok = self.expected.as_deref() == Some(&fp);
        *self.seen.lock().unwrap() = Some((fp, key.algorithm().to_string()));
        Ok(ok)
    }
}
pub(super) async fn open(
    app: &Arc<App>,
    owner: ObjectId,
    route: Vec<vault::Hop>,
    req: &Create,
    namespace: Option<String>,
) -> ApiResult<Process> {
    tokio::time::timeout(Duration::from_secs(90), async {
        let (ssh, parents) =
            super::route::connect(app, owner, route, test_connection::Trust::Saved(req)).await?;
        shell(ssh, parents, req, namespace.as_deref()).await
    })
    .await
    .map_err(|_| unavailable())?
}
pub(super) async fn authenticate<S>(
    app: &Arc<App>,
    owner: ObjectId,
    hop: &vault::Hop,
    trust: test_connection::Trust<'_>,
    position: usize,
    fallback: Option<legacy::Endpoint>,
    socket: S,
) -> ApiResult<client::Handle<Verify>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let id = hop.profile_id;
    let previous = hop.fingerprint.clone();
    let confirmed = match trust {
        test_connection::Trust::Saved(req)
            if req.trusted_host_id.as_deref() == Some(&id.to_hex())
                && req.trusted_hop_index == hop.index =>
        {
            req.trusted_fingerprint.as_ref()
        }
        test_connection::Trust::Draft(confirmations) => confirmations
            .iter()
            .find(|c| c.matches(position, hop))
            .map(|c| &c.fingerprint),
        _ => None,
    };
    let expected = confirmed.cloned().or_else(|| previous.clone());
    let observed = Arc::new(Mutex::new(None));
    let handler = Verify {
        expected: expected.clone(),
        seen: observed.clone(),
    };
    let result = client::connect_stream(
        Arc::new(client::Config {
            keepalive_interval: Some(Duration::from_secs(30)),
            keepalive_max: 3,
            ..Default::default()
        }),
        socket,
        handler,
    )
    .await;
    let seen = observed.lock().unwrap().clone();
    let Some((fingerprint, algorithm)) = seen else {
        return Err(unavailable());
    };
    if expected.as_ref() != Some(&fingerprint) {
        let mut err = ApiError::new(StatusCode::CONFLICT, "Confirm SSH host identity.");
        err.detail = json!({"code":"host_key_confirmation_required","fingerprint":fingerprint,"algorithm":algorithm,"previousFingerprint":previous,"hostId":id.to_hex(),"hopIndex":hop.index,"host":hop.host,"position":position,"port":hop.port,"machineId":hop.machine_id.map(|id|id.to_hex())});
        if let Some(endpoint) = fallback {
            err.detail["reachableAddress"] = json!(endpoint.address.to_string());
        }
        return Err(err);
    }
    if let Some(endpoint) = fallback {
        let id = hop.machine_id.ok_or_else(missing)?;
        let routes = legacy::candidates(app, owner, id, &hop.host, hop.port).await?;
        if !routes.is_some_and(|v| v.contains(&endpoint)) {
            return Err(unavailable());
        }
    }
    let mut ssh = result.map_err(|_| unavailable())?;
    if matches!(trust, test_connection::Trust::Saved(_)) {
        let field = hop.index.map_or_else(
            || "fingerprint".to_owned(),
            |i| format!("hops.{i}.fingerprint"),
        );
        let filter =
            doc! {"_id":id,"user_id":owner,"revision":&hop.revision,&field:previous.as_deref()};
        if app
            .collection(vault::COLLECTION)
            .update_one(filter, doc! {"$set":{&field:&fingerprint}})
            .await?
            .matched_count
            == 0
        {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "SSH profile changed. Reconnect to verify the host.",
            ));
        }
    }
    let c = &hop.credential;
    let auth = if c.method == "password" {
        ssh.authenticate_password(c.username.clone(), c.password.clone())
            .await
    } else {
        let method = c.method.clone();
        let username = c.username.clone();
        let pem = zeroize::Zeroizing::new(c.private_key.clone());
        let phrase = zeroize::Zeroizing::new(c.passphrase.clone());
        let certificate = c.certificate.clone();
        let (key, cert) = tokio::task::spawn_blocking(move || {
            let key = russh::keys::decode_secret_key(
                &pem,
                (!phrase.is_empty()).then_some(phrase.as_str()),
            )
            .map_err(|_| unavailable())?;
            let cert = if method == "certificate" {
                Some(
                    russh::keys::Certificate::from_openssh(certificate.trim())
                        .map_err(|_| unavailable())?,
                )
            } else {
                None
            };
            Ok::<_, ApiError>((Arc::new(key), cert))
        })
        .await
        .map_err(|_| unavailable())??;
        if let Some(cert) = cert {
            ssh.authenticate_openssh_cert(username, key, cert).await
        } else {
            let hash = ssh
                .best_supported_rsa_hash()
                .await
                .map_err(|_| unavailable())?
                .flatten();
            ssh.authenticate_publickey(username, PrivateKeyWithHashAlg::new(key, hash))
                .await
        }
    };
    if !auth.map_err(|_| unavailable())?.success() {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "SSH authentication failed. Check the saved credentials.",
        ));
    }
    Ok(ssh)
}
async fn await_request_reply(
    channel: &mut russh::Channel<client::Msg>,
    early_output: &mut Vec<u8>,
    declined: &'static str,
) -> ApiResult<()> {
    // Requests are serialized. Flow control and terminal output can arrive
    // before the acknowledgement, especially with OpenSSH session channels.
    loop {
        match channel.wait().await {
            Some(ChannelMsg::Success) => return Ok(()),
            Some(ChannelMsg::Failure) => return Err(ApiError::bad_request(declined)),
            None | Some(ChannelMsg::Close | ChannelMsg::Eof) => return Err(unavailable()),
            Some(ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. }) => {
                if data.len() > 64 * 1024 - early_output.len() {
                    return Err(unavailable());
                }
                early_output.extend_from_slice(&data);
            }
            Some(_) => {}
        }
    }
}
pub(super) async fn open_shell_channel(
    ssh: &client::Handle<Verify>,
    cols: u16,
    rows: u16,
) -> ApiResult<(russh::Channel<client::Msg>, Vec<u8>)> {
    open_pty(ssh, cols, rows, None).await
}
async fn open_pty(
    ssh: &client::Handle<Verify>,
    cols: u16,
    rows: u16,
    bootstrap: Option<&str>,
) -> ApiResult<(russh::Channel<client::Msg>, Vec<u8>)> {
    let mut ch = ssh
        .channel_open_session()
        .await
        .map_err(|_| unavailable())?;
    let setup = async {
        ch.request_pty(true, "xterm-256color", cols.into(), rows.into(), 0, 0, &[])
            .await
            .map_err(|_| unavailable())?;
        let mut early_output = Vec::new();
        await_request_reply(
            &mut ch,
            &mut early_output,
            "The SSH server declined the PTY.",
        )
        .await?;
        if let Some(script) = bootstrap {
            ch.exec(true, script).await.map_err(|_| unavailable())?;
        } else {
            ch.request_shell(true).await.map_err(|_| unavailable())?;
        }
        await_request_reply(
            &mut ch,
            &mut early_output,
            "The SSH server declined the shell.",
        )
        .await?;
        Ok(early_output)
    };
    match setup.await {
        Ok(output) => Ok((ch, output)),
        Err(error) => {
            let _ = tokio::time::timeout(Duration::from_millis(200), ch.close()).await;
            Err(error)
        }
    }
}
fn tmux_bootstrap(namespace: &str) -> String {
    let script = include_str!("tmux-bootstrap.sh")
        .replace("PH_NAMESPACE", namespace)
        .replace("PH_WRAPPER", include_str!("tmux-wrapper.sh"));
    format!("sh -c '{}'", script.replace('\'', "'\\''"))
}
fn supported_tmux(version: &[u8]) -> bool {
    let Some((major, minor)) = std::str::from_utf8(version)
        .ok()
        .and_then(|v| v.trim().strip_prefix("tmux "))
        .and_then(|v| v.split_once('.'))
    else {
        return false;
    };
    let digits = minor.trim_end_matches(|c: char| c.is_ascii_alphabetic());
    matches!((major.parse::<u16>(), digits.parse::<u16>()), (Ok(a),Ok(b)) if (a,b) >= (3,4))
}
#[cfg(test)]
#[test]
fn tmux_capability_requires_supported_version() {
    assert!(supported_tmux(b"tmux 3.4\n"));
    assert!(supported_tmux(b"tmux 3.7c\n"));
    assert!(!supported_tmux(b"tmux 3.1c\n"));
    assert!(!supported_tmux(b"bash: tmux: command not found"));
}

async fn has_tmux(ssh: &client::Handle<Verify>) -> bool {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let Ok(Ok(mut channel)) = tokio::time::timeout_at(deadline, ssh.channel_open_session()).await
    else {
        return false;
    };
    let probe = async {
        channel.exec(true, r#"sh -c 'for t in tmux /opt/homebrew/bin/tmux /usr/local/bin/tmux; do command -v "$t" >/dev/null && exec "$t" -V; done; exit 1'"#).await.ok()?;
        let mut answer = Vec::new();
        let mut success = false;
        while let Some(message) = channel.wait().await {
            match message {
                ChannelMsg::Data { data } if answer.len() + data.len() <= 64 => {
                    answer.extend_from_slice(&data)
                }
                ChannelMsg::Data { .. } | ChannelMsg::Failure => return None,
                ChannelMsg::ExitStatus { exit_status } => success = exit_status == 0,
                ChannelMsg::Close => break,
                _ => {}
            }
        }
        Some(success && supported_tmux(&answer))
    };
    let result = tokio::time::timeout_at(deadline, probe)
        .await
        .ok()
        .flatten()
        .unwrap_or(false);
    let _ = tokio::time::timeout(Duration::from_millis(200), channel.close()).await;
    result
}
type TmuxRequest = (i16, tokio::sync::oneshot::Sender<bool>);

async fn tmux_control(
    ssh: Arc<client::Handle<Verify>>,
    namespace: Option<String>,
    mut requests: mpsc::Receiver<TmuxRequest>,
) {
    // Reuse one non-PTY exec channel during a swipe. Each delta still checks the
    // attached client's identity and current pane, including after a detach.
    let command = namespace.map(|namespace| {
        let probe = include_str!("tmux-status.sh").replace("PH_NAMESPACE", &namespace).replace("PH_SCROLL", "$distance");
        let script = format!("while IFS= read -r distance; do\nif [ \"$(\n{probe}\n)\" = active ]; then printf 1; else printf 0; fi\ndone");
        format!("sh -c {}", super::file_upload::quote(&script))
    });
    let mut channel: Option<russh::Channel<client::Msg>> = None;
    loop {
        let request = if channel.is_some() {
            match tokio::time::timeout(Duration::from_secs(3), requests.recv()).await {
                Ok(request) => request,
                Err(_) => {
                    if let Some(idle) = channel.take() { let _ = idle.close().await; }
                    continue;
                }
            }
        } else {
            requests.recv().await
        };
        let Some((lines, mut reply)) = request else { break; };
        let Some(command) = command.as_ref() else { let _ = reply.send(false); continue; };
        let operation = async {
            if channel.is_none() {
                channel = Some(ssh.channel_open_session().await.ok()?);
                channel.as_ref()?.exec(true, command.as_bytes()).await.ok()?;
            }
            let ch = channel.as_mut()?;
            ch.data_bytes(format!("{lines}\n").into_bytes()).await.ok()?;
            while let Some(message) = ch.wait().await {
                match message {
                    ChannelMsg::Data { data } if data.as_ref() == b"1" => return Some(true),
                    ChannelMsg::Data { data } if data.as_ref() == b"0" => return Some(false),
                    ChannelMsg::Data { .. } | ChannelMsg::Eof | ChannelMsg::Close | ChannelMsg::Failure => break,
                    _ => {}
                }
            }
            None
        };
        let handled = tokio::select! {
            _ = reply.closed() => None,
            result = tokio::time::timeout(Duration::from_secs(3), operation) => result.ok().flatten(),
        };
        if handled.is_none() {
            // A delayed acknowledgement can only belong to the discarded channel.
            if let Some(stale) = channel.take() { let _ = stale.close().await; }
        }
        let _ = reply.send(handled.unwrap_or(false));
    }
    if let Some(ch) = channel { let _ = ch.close().await; }
}
async fn shell(
    ssh: client::Handle<Verify>,
    parents: Vec<client::Handle<Verify>>,
    req: &Create,
    namespace: Option<&str>,
) -> ApiResult<Process> {
    let transfers = Arc::new(super::file_upload::Transfers::new(namespace.map(str::to_owned)));
    let bootstrap = match namespace {
        Some(namespace) if has_tmux(&ssh).await => Some(tmux_bootstrap(namespace)),
        _ => None,
    };
    let bootstrap = if super::file_upload::execute(&ssh, "sh -c 'test -r /proc/self/stat && printf porthub-context'".into()).await.ok().as_deref() == Some(b"porthub-context") {
        let script = format!("mask=$(umask); umask 077; if mkdir {dir}; then cat /proc/$$/stat > {dir}/identity; fi; umask \"$mask\"; exec {shell}",
            dir=super::file_upload::quote(&transfers.context_directory), shell=bootstrap.unwrap_or_else(||"\"${SHELL:-/bin/sh}\" -l".into()));
        Some(format!("sh -c {}", super::file_upload::quote(&script)))
    } else { bootstrap };
    let (mut ch, early_output) = match bootstrap {
        Some(command) => match open_pty(&ssh, req.cols, req.rows, Some(&command)).await {
            Ok(channel) => channel,
            Err(_) => open_shell_channel(&ssh, req.cols, req.rows).await?,
        },
        None => open_shell_channel(&ssh, req.cols, req.rows).await?,
    };
    let namespace = namespace.map(str::to_owned);
    let (tx, mut inputs) = mpsc::channel(64);
    let (outputs, rx) = mpsc::channel(32);
    let cancel = CancellationToken::new();
    let stop = cancel.clone();
    let exited = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let exit_status = exited.clone();
    tokio::spawn(async move {
        let connection = Arc::new(ssh);
        let (tmux_requests, receiver) = mpsc::channel(1);
        let tmux = tmux_control(connection.clone(), namespace, receiver);
        tokio::pin!(tmux);
        let _parents = parents;
        let staging = Arc::new(super::image_paste::Staging::default());
        let mut uploads = tokio::task::JoinSet::new();
        let mut expiry = tokio::time::interval(Duration::from_secs(60));
        expiry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        expiry.tick().await;
        if !early_output.is_empty() && outputs.send(early_output).await.is_err() {
            return;
        }
        // SSH EOF only closes the output stream; the exit-status can follow it.
        let mut end_deadline = None;
        loop {
            tokio::select! {
                biased;
                _ = stop.cancelled() => break,
                _ = &mut tmux => break,
                _ = uploads.join_next(), if !uploads.is_empty() => {},
                _ = expiry.tick(), if uploads.is_empty() => {
                    let staging = staging.clone();
                    let transfers = transfers.clone();
                    uploads.spawn(async move {let _ = tokio::time::timeout(Duration::from_secs(10),async { staging.expire(false).await; transfers.expire(false).await; }).await;});
                },
                _ = async { if let Some(deadline) = end_deadline { tokio::time::sleep_until(deadline).await; } }, if end_deadline.is_some() => break,
                msg = ch.wait() => match msg {
                    Some(ChannelMsg::Data {data} | ChannelMsg::ExtendedData {data,..}) => {
                        if outputs.send(data.to_vec()).await.is_err() { break; }
                    }
                    Some(ChannelMsg::ExitStatus {..} | ChannelMsg::ExitSignal {..}) => {
                        exit_status.store(true, std::sync::atomic::Ordering::Release);
                        end_deadline.get_or_insert_with(|| tokio::time::Instant::now() + Duration::from_secs(3));
                    }
                    Some(ChannelMsg::Eof) => {
                        end_deadline.get_or_insert_with(|| tokio::time::Instant::now() + Duration::from_secs(3));
                    }
                    None | Some(ChannelMsg::Close) => break,
                    _ => {}
                },
                input = inputs.recv(), if end_deadline.is_none() => {
                    let result = match input {
                        Some(Input::Bytes(bytes)) => ch.data_bytes(bytes).await,
                        Some(Input::Resize(cols,rows)) => ch.window_change(cols.into(),rows.into(),0,0).await,
                        Some(Input::TmuxStatus(reply)) => {
                            let _ = tmux_requests.try_send((0, reply));
                            continue;
                        },
                        Some(Input::TmuxScroll(lines, reply)) => {
                            let _ = tmux_requests.try_send((lines, reply));
                            continue;
                        },
                        Some(Input::Image(mut upload)) => {
                            let connection = connection.clone();
                            let staging = staging.clone();
                            uploads.spawn(async move {
                                let result = tokio::select! {
                                    _ = upload.reply.closed() => return,
                                    result = tokio::time::timeout(Duration::from_secs(180),staging.upload(&connection,upload.bytes,upload.extension)) => result
                                        .map_err(|_|"Image transfer timed out.".to_owned())
                                        .and_then(|r|r.map_err(|e|format!("Image transfer failed: {e}"))),
                                };
                                let _ = upload.reply.send(result);
                            });
                            continue;
                        },
                        Some(Input::File(mut upload)) => {
                            let connection = connection.clone();
                            let transfers = transfers.clone();
                            uploads.spawn(async move {
                                let result = tokio::select! {
                                    _ = upload.reply.closed() => return,
                                    result = transfers.handle(&connection, upload.actor, upload.command) => result.map_err(|error|error.to_string()),
                                };
                                let _ = upload.reply.send(result);
                            });
                            continue;
                        },
                        None => break,
                    };
                    if result.is_err() { break; }
                }
            }
        }
        // Signal terminal completion before potentially slow remote-file cleanup.
        drop(outputs);
        uploads.abort_all();
        while uploads.join_next().await.is_some() {}
        let _ = tokio::time::timeout(Duration::from_secs(10),staging.expire(true)).await;
        let _ = tokio::time::timeout(Duration::from_secs(10),transfers.expire(true)).await;
        let dir = super::file_upload::quote(&transfers.context_directory);
        let _ = tokio::time::timeout(Duration::from_secs(5), super::file_upload::execute(&connection, format!("rm -f {dir}/identity; rmdir {dir} 2>/dev/null"))).await;
        let _ = tokio::time::timeout(Duration::from_secs(1), ch.close()).await;
    });
    Ok(Process {
        input: tx,
        output: rx,
        cancel,
        exited,
    })
}

#[cfg(test)]
#[tokio::test]
#[ignore = "requires an explicitly configured OpenSSH server and account"]
async fn openssh_interactive_shell() -> anyhow::Result<()> {
    use anyhow::Context;
    let socket =
        tokio::net::TcpStream::connect(std::env::var("PORTHUB_TEST_OPENSSH_ADDRESS")?).await?;
    let handler = Verify {
        expected: Some(std::env::var("PORTHUB_TEST_OPENSSH_FINGERPRINT")?),
        seen: Arc::default(),
    };
    let mut ssh = client::connect_stream(Arc::default(), socket, handler).await?;
    let auth = ssh
        .authenticate_password(
            std::env::var("PORTHUB_TEST_OPENSSH_USER")?,
            std::env::var("PORTHUB_TEST_OPENSSH_PASSWORD")?,
        )
        .await?;
    anyhow::ensure!(auth.success(), "test account authentication failed");
    let req: Create = serde_json::from_value(json!({"hostId":"test","cols":80,"rows":24}))?;
    let mut process = shell(ssh, Vec::new(), &req, None)
        .await
        .map_err(|e| anyhow::anyhow!("{}", e.detail))?;
    let command = match std::env::var("PORTHUB_TEST_OPENSSH_SHELL").as_deref() {
        Ok("cmd") => "set PH_CONFIRM=73\r\necho PH_SHELL_%PH_CONFIRM%_OK\r\nexit\r\n",
        Ok("powershell") => "$n=73\r\nWrite-Output (\"PH_SHELL_{0}_OK\" -f $n)\r\nexit\r\n",
        _ => "printf 'PH_SHELL_%d_OK\\n' 73; exit\n",
    };
    process
        .input
        .send(Input::Bytes(command.as_bytes().to_vec()))
        .await
        .map_err(|_| anyhow::anyhow!("SSH input closed"))?;
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut output = Vec::new();
        while let Some(chunk) = process.output.recv().await {
            output.extend(chunk);
            if String::from_utf8_lossy(&output).contains("PH_SHELL_73_OK") {
                return Some(());
            }
        }
        None
    })
    .await?
    .context("remote shell did not execute the command")?;
    Ok(())
}

#[cfg(test)]
#[tokio::test]
#[ignore = "requires an explicitly configured OpenSSH server and account"]
async fn openssh_image_paste_stages_private_bytes_and_cleans_up() -> anyhow::Result<()> {
    use anyhow::ensure;
    let ssh = openssh_fixture().await?;
    let staging = super::image_paste::Staging::default();
    let mut png = std::io::Cursor::new(Vec::new());
    image::DynamicImage::new_rgb8(2,2).write_to(&mut png,image::ImageFormat::Png)?;
    let mut bytes = png.into_inner();
    let small_png = axum::body::Bytes::copy_from_slice(&bytes);
    bytes.resize(super::image_paste::LIMIT,0);
    ensure!(super::image_paste::extension(&bytes)? == "png");
    let path = staging.upload(&ssh,bytes.clone().into(),"png").await?;
    let channel = ssh.channel_open_session().await?;
    channel.request_subsystem(true,"sftp").await?;
    let sftp = russh_sftp::client::SftpSession::new(channel.into_stream()).await?;
    let result = async {
        ensure!(path.starts_with("/tmp/") || path.starts_with("/private/tmp/"),"image must be in the remote temporary directory");
        ensure!(sftp.metadata(path.rsplit_once('/').unwrap().0).await?.permissions.unwrap_or_default() & 0o777 == 0o700);
        for _ in 0..6 {
            let next = staging.upload(&ssh, small_png.clone(), "png").await?;
            ensure!(sftp.read(next).await? == small_png.as_ref());
        }
        ensure!(sftp.read(&path).await? == bytes);
        ensure!(sftp.metadata(&path).await?.permissions.unwrap_or_default() & 0o777 == 0o600);
        anyhow::Ok(())
    }.await;
    staging.expire(true).await;
    ensure!(sftp.symlink_metadata(&path).await.is_err(),"Clipboard staging must be removed");
    ensure!(sftp.symlink_metadata(path.rsplit_once('/').unwrap().0).await.is_err(),"Empty staging folder must be removed");
    result
}

#[cfg(test)]
async fn openssh_fixture() -> anyhow::Result<client::Handle<Verify>> {
    let socket = tokio::net::TcpStream::connect(std::env::var("PORTHUB_TEST_OPENSSH_ADDRESS")?).await?;
    let mut ssh = client::connect_stream(Arc::default(),socket,Verify {
        expected:Some(std::env::var("PORTHUB_TEST_OPENSSH_FINGERPRINT")?),seen:Arc::default(),
    }).await?;
    let username=std::env::var("PORTHUB_TEST_OPENSSH_USER")?;
    if let Ok(password)=std::env::var("PORTHUB_TEST_OPENSSH_PASSWORD") {
        anyhow::ensure!(ssh.authenticate_password(username,password).await?.success());
    } else {
        let key = russh::keys::load_secret_key(std::env::var("PORTHUB_TEST_OPENSSH_KEY")?,None)?;
        anyhow::ensure!(ssh.authenticate_publickey(username,PrivateKeyWithHashAlg::new(Arc::new(key),None)).await?.success());
    }
    Ok(ssh)
}

#[cfg(test)]
#[tokio::test]
#[ignore = "requires an explicitly configured OpenSSH server, SFTP and Python 3"]
async fn openssh_workspace_edits_and_detects_conflicts() -> anyhow::Result<()> {
    use super::workspace::{perform, Operation::*};
    use base64::{engine::general_purpose::STANDARD, Engine};
    let ssh = openssh_fixture().await?;
    let transfers = super::file_upload::Transfers::new(None);
    let sftp = super::file_upload::sftp(&ssh).await?;
    let home = perform(&transfers, &ssh, Root).await?;
    let dir = format!("{}/.porthub-editor-test-{}", home["path"].as_str().unwrap(), Uuid::new_v4());
    sftp.create_dir(&dir).await?;
    let path = format!("{dir}/sample.py");
    let result = async {
        sftp.create(&path).await?.close().await?;
        sftp.write(&path, b"one").await?;
        let listing = perform(&transfers, &ssh, List {path: dir.clone()}).await?;
        anyhow::ensure!(listing["entries"] == json!([["sample.py", 1]]));
        let before = perform(&transfers, &ssh, Read {path: path.clone()}).await?;
        anyhow::ensure!(before["data"] == STANDARD.encode(b"one"));
        let save = || Save {path: path.clone(), revision: before["revision"].as_str().unwrap().into(), data: STANDARD.encode(b"two")};
        perform(&transfers, &ssh, save()).await?;
        anyhow::ensure!(sftp.read(&path).await? == b"two");
        anyhow::ensure!(perform(&transfers, &ssh, save()).await.unwrap_err().to_string().contains("changed on the host"));
        anyhow::ensure!(sftp.read(&path).await? == b"two");
        anyhow::Ok(())
    }.await;
    let _ = sftp.remove_file(&path).await;
    sftp.remove_dir(dir).await?;
    result
}

#[cfg(test)]
#[tokio::test]
#[ignore = "requires an explicitly configured OpenSSH server and SFTP"]
async fn openssh_explorer_drop_uploads_into_chosen_directory() -> anyhow::Result<()> {
    use super::file_upload::{sftp, Command, Transfers};
    let ssh = openssh_fixture().await?;
    let client = sftp(&ssh).await?;
    let directory = format!("{}/.porthub-drop-test-{}", client.canonicalize(".").await?, Uuid::new_v4());
    client.create_dir(&directory).await?;
    let transfers = Transfers::new(None);
    let destination = format!("{directory}/example.png");
    let result = async {
        let begin = serde_json::from_value(json!({
            "name": "example.png", "size": 3, "directory": directory, "explorer": true
        }))?;
        let job = transfers.handle(&ssh, "owner".into(), Command::Begin(begin)).await?;
        let id = Uuid::parse_str(job["id"].as_str().unwrap())?;
        anyhow::ensure!(job["attachment"] == false);
        transfers.handle(&ssh, "owner".into(), Command::Chunk(id, 0, axum::body::Bytes::from_static(b"abc"))).await?;
        let response = transfers.handle(&ssh, "owner".into(), Command::Finish(id)).await?;
        anyhow::ensure!(response["path"] == destination && response["attach"] == false);
        anyhow::ensure!(client.read(&destination).await? == b"abc");
        anyhow::Ok(())
    }.await;
    transfers.expire(true).await;
    let _ = client.remove_file(destination).await;
    client.remove_dir(directory).await?;
    result
}

#[cfg(test)]
#[tokio::test]
#[ignore = "requires an explicitly configured OpenSSH fixture with a disposable attached tmux pane"]
async fn openssh_tmux_control_scrolls_across_idle_reconnect() -> anyhow::Result<()> {
    let ssh = Arc::new(openssh_fixture().await?);
    let namespace = std::env::var("PORTHUB_TEST_TMUX_NAMESPACE")?;
    anyhow::ensure!(namespace.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));
    let (tx, rx) = mpsc::channel(1);
    let worker = tokio::spawn(tmux_control(ssh, Some(namespace), rx));
    for lines in [0, -4, -12, -1] {
        if lines == -1 { tokio::time::sleep(Duration::from_millis(3300)).await; }
        let (reply, result) = tokio::sync::oneshot::channel();
        tx.send((lines, reply)).await?;
        anyhow::ensure!(tokio::time::timeout(Duration::from_secs(4), result).await??);
    }
    drop(tx);
    worker.await?;
    Ok(())
}
