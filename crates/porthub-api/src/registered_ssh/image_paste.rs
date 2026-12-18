//! Private, bounded image staging on the terminal's existing SSH connection.
//! Files expire after ten minutes, are removed on session close, and stale files
//! from interrupted gateways are swept on the next paste to the same account.
use super::{client::Verify, *};
use anyhow::{ensure, Context, Result};
use axum::body::Bytes;
use russh_sftp::{
    client::SftpSession,
    protocol::{FileAttributes, OpenFlags},
};
use std::{collections::VecDeque, time::Duration};
use tokio::{
    io::AsyncWriteExt,
    sync::{oneshot, Mutex},
    time::Instant,
};

pub(super) const LIMIT: usize = 50 * 1024 * 1024;
const TTL: Duration = Duration::from_secs(600);
const PREFIX: &str = ".porthub-paste-";
pub(super) struct Upload {
    pub bytes: Bytes,
    pub extension: &'static str,
    pub reply: oneshot::Sender<Result<String, String>>,
}
#[derive(Default)]
pub(super) struct Staging(Mutex<Option<Storage>>);
struct Storage {
    sftp: std::sync::Arc<SftpSession>,
    sweep: tokio::task::JoinSet<()>,
    pending_sweep: Option<(String, String)>,
    directory: String,
    files: VecDeque<(String, Instant)>,
}
pub(super) fn extension(bytes: &[u8]) -> Result<&'static str> {
    ensure!(
        !bytes.is_empty() && bytes.len() <= LIMIT,
        "Images must be 50 MB or smaller."
    );
    let format = image::guess_format(bytes).context("Paste a PNG, JPEG, WebP or GIF image.")?;
    let ext = match format {
        image::ImageFormat::Png => "png",
        image::ImageFormat::Jpeg => "jpg",
        image::ImageFormat::WebP => "webp",
        image::ImageFormat::Gif => "gif",
        _ => anyhow::bail!("Paste a PNG, JPEG, WebP or GIF image."),
    };
    let (width, height) =
        image::ImageReader::with_format(std::io::Cursor::new(bytes), format).into_dimensions()?;
    ensure!(
        width > 0 && height > 0 && u64::from(width) * u64::from(height) <= 100_000_000,
        "Image dimensions are too large."
    );
    Ok(ext)
}
fn owned_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix(PREFIX) else {
        return false;
    };
    let Some((id, ext)) = rest.rsplit_once('.') else {
        return false;
    };
    Uuid::parse_str(id).is_ok() && matches!(ext, "png" | "jpg" | "webp" | "gif")
}
async fn sweep_stale(sftp: &SftpSession, home: &str, temp: &str, current: &str) -> Result<()> {
    let home_attrs = sftp.metadata(home).await?;
    let now = chrono::Utc::now().timestamp().max(0) as u64;
    // Only our private, UUID-named folders owned by this SSH account.
    for entry in sftp.read_dir(temp).await? {
        let name = entry.file_name();
        let attrs = entry.metadata();
        if !name
            .strip_prefix(PREFIX)
            .is_some_and(|id| Uuid::parse_str(id).is_ok())
            || format!("{temp}/{name}") == current
            || !attrs.is_dir()
            || attrs.uid != home_attrs.uid
            || !attrs
                .mtime
                .is_some_and(|at| now.saturating_sub(at.into()) > 3600)
        {
            continue;
        }
        let dir = format!("{temp}/{name}");
        if let Ok(entries) = sftp.read_dir(&dir).await {
            for file in entries {
                let meta = file.metadata();
                if owned_name(&file.file_name())
                    && meta.is_regular()
                    && meta.uid == home_attrs.uid
                    && meta
                        .mtime
                        .is_some_and(|at| now.saturating_sub(at.into()) > 3600)
                {
                    let _ = sftp.remove_file(file.path()).await;
                }
            }
            let _ = sftp.remove_dir(dir).await; // Fails safely if anything else remains.
        }
    }
    Ok(())
}

impl Staging {
    pub async fn upload(
        &self,
        ssh: &russh::client::Handle<Verify>,
        bytes: Bytes,
        extension: &str,
    ) -> Result<String> {
        let mut state = self.0.lock().await;
        if state.is_none() {
            let channel = ssh.channel_open_session().await?;
            channel.request_subsystem(true, "sftp").await?;
            let sftp = SftpSession::new(channel.into_stream())
                .await
                .context("This SSH server must enable SFTP for image paste.")?;
            let home = sftp.canonicalize(".").await?;
            ensure!(
                !home.contains(['\r', '\n', '\x1b', '\0']),
                "Unsupported remote home path"
            );
            let windows = home.trim_start_matches('/').as_bytes().get(1) == Some(&b':');
            let temp = sftp
                .canonicalize(if windows {
                    format!("{home}/AppData/Local/Temp")
                } else {
                    "/tmp".into()
                })
                .await
                .context("The remote temporary directory is unavailable.")?;
            let directory = format!("{temp}/{PREFIX}{}", Uuid::new_v4());
            sftp.create_dir(&directory).await?;
            if let Err(error) = sftp
                .set_metadata(
                    &directory,
                    FileAttributes {
                        permissions: Some(0o700),
                        ..Default::default()
                    },
                )
                .await
            {
                let _ = sftp.remove_dir(&directory).await;
                return Err(error.into());
            }
            *state = Some(Storage {
                sftp: std::sync::Arc::new(sftp),
                sweep: tokio::task::JoinSet::new(),
                pending_sweep: Some((home, temp)),
                directory,
                files: VecDeque::new(),
            });
        }
        let storage = state.as_mut().unwrap();
        storage.expire(false).await;
        let path = format!(
            "{}/{PREFIX}{}.{}",
            storage.directory,
            Uuid::new_v4(),
            extension
        );
        // Exclusive creation, mode 0600: no overwrite or symlink following.
        let mut file = storage
            .sftp
            .open_with_flags_and_attributes(
                &path,
                OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::EXCLUDE,
                FileAttributes {
                    permissions: Some(0o600),
                    ..Default::default()
                },
            )
            .await?;
        storage.files.push_back((path.clone(), Instant::now()));
        let result = async {
            file.write_all(&bytes).await?;
            file.shutdown().await?;
            file.close().await?;
            anyhow::Ok(())
        }
        .await;
        if let Err(error) = result {
            let _ = storage.sftp.remove_file(&path).await;
            storage.files.retain(|(p, _)| p != &path);
            return Err(error);
        }
        // Walking a large remote temporary directory can cost dozens of
        // round trips. Start maintenance only after the first successful write.
        // The task owns no staging lock and is cancelled when storage drops.
        if let Some((home, temp)) = storage.pending_sweep.take() {
            let sftp = storage.sftp.clone();
            let current = storage.directory.clone();
            storage.sweep.spawn(async move {
                let _ = tokio::time::timeout(
                    Duration::from_secs(60),
                    sweep_stale(&sftp, &home, &temp, &current),
                )
                .await;
            });
        }
        // Windows OpenSSH uses /C:/... in SFTP but Windows apps expect C:/...
        Ok(
            if path.as_bytes().get(2) == Some(&b':') && path.starts_with('/') {
                path[1..].into()
            } else {
                path
            },
        )
    }
    pub async fn expire(&self, all: bool) {
        let mut state = self.0.lock().await;
        if let Some(storage) = state.as_mut() {
            storage.expire(all).await;
            if storage.files.is_empty() && storage.sftp.remove_dir(&storage.directory).await.is_ok()
            {
                let _ = storage.sftp.close().await;
                *state = None;
            }
        }
    }
}
impl Storage {
    async fn expire(&mut self, all: bool) {
        while self
            .files
            .front()
            .is_some_and(|(_, at)| all || at.elapsed() >= TTL)
        {
            let (path, _) = self.files.front().unwrap();
            if let Err(error) = self.sftp.remove_file(path).await {
                if !matches!(error, russh_sftp::client::error::Error::Status(status) if status.status_code == russh_sftp::protocol::StatusCode::NoSuchFile)
                {
                    break;
                }
            }
            self.files.pop_front();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validates_actual_image_and_limits_cleanup_to_generated_names() {
        assert!(extension(b"not an image").is_err());
        assert!(owned_name(&format!("{PREFIX}{}.png", Uuid::new_v4())));
        for name in [
            "photo.png",
            ".porthub-paste-not-a-uuid.png",
            ".porthub-paste-../photo.png",
        ] {
            assert!(!owned_name(name));
        }
    }
}
