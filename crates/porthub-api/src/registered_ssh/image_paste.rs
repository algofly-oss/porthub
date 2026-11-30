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
    sftp: SftpSession,
    home: String,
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
            let now = chrono::Utc::now().timestamp().max(0) as u64;
            // Only exact generated filenames, never directories or user files.
            // Ignore inaccessible entries rather than broadening deletion scope.
            for entry in sftp.read_dir(&home).await? {
                let name = entry.file_name();
                let attrs = entry.metadata();
                if owned_name(&name)
                    && attrs.is_regular()
                    && attrs
                        .mtime
                        .is_some_and(|at| now.saturating_sub(at.into()) > 3600)
                {
                    let _ = sftp.remove_file(format!("{home}/{name}")).await;
                }
            }
            *state = Some(Storage {
                sftp,
                home,
                files: VecDeque::new(),
            });
        }
        let storage = state.as_mut().unwrap();
        storage.expire(false).await;
        ensure!(
            storage.files.len() < 4,
            "Four images are awaiting expiry. Try again shortly."
        );
        let path = format!("{}/{PREFIX}{}.{}", storage.home, Uuid::new_v4(), extension);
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
        if let Some(storage) = self.0.lock().await.as_mut() {
            storage.expire(all).await;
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
            let (path, _) = self.files.pop_front().unwrap();
            let _ = self.sftp.remove_file(path).await;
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
