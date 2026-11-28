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
) -> ApiResult<Process> {
    tokio::time::timeout(Duration::from_secs(90), async {
        let (ssh, parents) = super::route::connect(app, owner, route, req).await?;
        shell(ssh, parents, req).await
    })
    .await
    .map_err(|_| unavailable())?
}
pub(super) async fn authenticate<S>(
    app: &Arc<App>,
    owner: ObjectId,
    hop: &vault::Hop,
    req: &Create,
    socket: S,
) -> ApiResult<client::Handle<Verify>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let id = hop.profile_id;
    let previous = hop.fingerprint.clone();
    let confirm = req.trusted_host_id.as_deref() == Some(id.to_hex().as_str())
        && req.trusted_hop_index == hop.index;
    let expected = if confirm {
        req.trusted_fingerprint.clone().or_else(|| previous.clone())
    } else {
        previous.clone()
    };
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
        err.detail = json!({"code":"host_key_confirmation_required","fingerprint":fingerprint,"algorithm":algorithm,"previousFingerprint":previous,"hostId":id.to_hex(),"hopIndex":hop.index,"host":hop.host});
        return Err(err);
    }
    let mut ssh = result.map_err(|_| unavailable())?;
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
async fn shell(
    ssh: client::Handle<Verify>,
    parents: Vec<client::Handle<Verify>>,
    req: &Create,
) -> ApiResult<Process> {
    let mut ch = ssh
        .channel_open_session()
        .await
        .map_err(|_| unavailable())?;
    ch.request_pty(
        true,
        "xterm-256color",
        req.cols.into(),
        req.rows.into(),
        0,
        0,
        &[],
    )
    .await
    .map_err(|_| unavailable())?;
    if !matches!(ch.wait().await, Some(ChannelMsg::Success)) {
        return Err(ApiError::bad_request("The SSH server declined the PTY."));
    }
    ch.request_shell(true).await.map_err(|_| unavailable())?;
    if !matches!(ch.wait().await, Some(ChannelMsg::Success)) {
        return Err(ApiError::bad_request("The SSH server declined the shell."));
    }
    let (tx, mut inputs) = mpsc::channel(64);
    let (outputs, rx) = mpsc::channel(32);
    let cancel = CancellationToken::new();
    let stop = cancel.clone();
    tokio::spawn(async move {
        let _connection = ssh;
        let _parents = parents;
        loop {
            tokio::select! {biased;_=stop.cancelled()=>break,
                b=ch.wait()=>match b{Some(ChannelMsg::Data{data}|ChannelMsg::ExtendedData{data,..})=>{if outputs.send(data.to_vec()).await.is_err(){break}},None|Some(ChannelMsg::Close|ChannelMsg::Eof)=>break,_=>{}},
                i=inputs.recv()=>{let res=match i{Some(Input::Bytes(b))=>ch.data_bytes(b).await,Some(Input::Resize(c,r))=>ch.window_change(c.into(),r.into(),0,0).await,None=>break};if res.is_err(){break}}
            }
        }
        let _ = tokio::time::timeout(Duration::from_secs(1), ch.close()).await;
    });
    Ok(Process {
        input: tx,
        output: rx,
        cancel,
    })
}
