//! Interactive file access on an owner's existing SSH connection.
use super::{
    client::Verify,
    file_upload::{quote, sftp, Transfers},
};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use russh::ChannelMsg;
use russh_sftp::protocol::FileAttributes;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;

const MAX_BYTES: usize = 2 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
pub(super) enum Operation {
    Root,
    List {
        path: String,
    },
    Stat {
        path: String,
    },
    Read {
        path: String,
    },
    Save {
        path: String,
        revision: String,
        data: String,
    },
}

fn file_type(attrs: &FileAttributes) -> u8 {
    if attrs.is_dir() {
        2
    } else if attrs.is_regular() {
        1
    } else {
        0
    }
}

fn attributes(attrs: &FileAttributes) -> Value {
    json!({
        "type": file_type(attrs),
        "size": attrs.size.unwrap_or(0),
        "mtime": u64::from(attrs.mtime.unwrap_or(0)) * 1000,
        "ctime": 0
    })
}

pub(super) async fn perform(
    transfers: &Transfers,
    ssh: &russh::client::Handle<Verify>,
    op: Operation,
) -> Result<Value> {
    use Operation::*;
    let path = match &op {
        Root => {
            let context = transfers.context(ssh).await;
            let fallback = context.directory.is_none();
            let folder = sftp(ssh)
                .await?
                .canonicalize(context.directory.as_deref().unwrap_or("."))
                .await?;
            return Ok(json!({"path": folder, "homeFallback": fallback}));
        }
        List { path } | Stat { path } | Read { path } | Save { path, .. } => path,
    };
    ensure!(
        path.starts_with('/') && !path.contains('\0') && path.len() <= 4096,
        "Invalid file path"
    );
    if let Save {
        path,
        revision,
        data,
    } = op
    {
        ensure!(
            revision.len() == 64 && revision.bytes().all(|c| c.is_ascii_hexdigit()),
            "Reopen the file before saving"
        );
        let bytes = STANDARD.decode(data)?;
        ensure!(bytes.len() <= MAX_BYTES, "Files must be 2 MiB or smaller");
        let mut channel = ssh.channel_open_session().await?;
        channel
            .exec(
                true,
                format!(
                    "python3 -c {} {} {} {}",
                    quote(include_str!("workspace-save.py")),
                    quote(&path),
                    quote(&revision),
                    bytes.len()
                ),
            )
            .await?;
        channel.data(bytes.as_slice()).await?;
        channel.eof().await?;
        let mut result = Vec::new();
        while let Some(msg) = channel.wait().await {
            if let ChannelMsg::Data { data } = msg {
                ensure!(result.len() + data.len() < 8192, "Unexpected save response");
                result.extend_from_slice(&data);
            }
        }
        let response: Value =
            serde_json::from_slice(&result).context("Saving requires Python 3 on the SSH host")?;
        if let Some(message) = response["error"].as_str() {
            anyhow::bail!("{}", message);
        }
        ensure!(
            response["revision"].is_string(),
            "Save could not be verified"
        );
        return Ok(response);
    }
    let client = sftp(ssh).await?;
    match op {
        List { path } => {
            use futures_util::{stream, StreamExt};
            let directory = client.read_dir(path).await?;
            let entries: Vec<_> = stream::iter(directory)
                .filter(|entry| {
                    std::future::ready(!matches!(entry.file_name().as_str(), "." | ".."))
                })
                .map(|entry| {
                    let client = &client;
                    async move {
                        let attrs = entry.metadata();
                        let kind = if attrs.is_symlink() {
                            64 | client
                                .metadata(entry.path())
                                .await
                                .map(|target| file_type(&target))
                                .unwrap_or(0)
                        } else {
                            file_type(&attrs)
                        };
                        (entry.file_name(), kind)
                    }
                })
                .buffer_unordered(8)
                .collect()
                .await;
            Ok(json!({"entries": entries}))
        }
        Stat { path } => Ok(attributes(&client.metadata(path).await?)),
        Read { path } => {
            let attrs = client.metadata(&path).await?;
            ensure!(
                attrs.is_regular() && attrs.size.unwrap_or(0) <= MAX_BYTES as u64,
                "Choose a regular file of 2 MiB or less"
            );
            let mut bytes = Vec::new();
            client
                .open(path)
                .await?
                .take(MAX_BYTES as u64 + 1)
                .read_to_end(&mut bytes)
                .await?;
            ensure!(bytes.len() <= MAX_BYTES, "File exceeds 2 MiB");
            Ok(
                json!({"data": STANDARD.encode(&bytes), "revision": format!("{:x}", Sha256::digest(&bytes))}),
            )
        }
        Root | Save { .. } => unreachable!(),
    }
}
