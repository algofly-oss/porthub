//! Bounded parallel SFTP uploads bound to the existing terminal connection.
use super::{client::Verify, *};
use anyhow::{bail, ensure, Context, Result};
use axum::body::Bytes;
use russh::ChannelMsg;
use russh_sftp::{client::SftpSession, protocol::{FileAttributes, OpenFlags}};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, sync::{atomic::{AtomicBool, Ordering}, LazyLock}, time::{Duration, Instant}};
use tokio::{io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt}, sync::{Mutex, RwLock, Semaphore, OwnedSemaphorePermit}};

pub const CHUNK: usize = 4 * 1024 * 1024;
pub const LIMIT: usize = 50 * 1024 * 1024;
static SLOTS: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(8)));

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Begin {
    name: String,
    size: usize,
    directory: Option<String>,
    #[serde(default)]
    explorer: bool,
}
pub enum Command {
    Workspace(super::workspace::Operation),
    Begin(Begin), Chunk(Uuid, usize, Bytes), Finish(Uuid), Cancel(Uuid),
}
pub struct Request {
    pub actor: String,
    pub command: Command,
    pub reply: tokio::sync::oneshot::Sender<Result<Value, String>>,
}
#[derive(Default, Deserialize, Clone)]
pub struct TerminalContext {
    pub directory: Option<String>,
    application: Option<String>,
    identity: Option<String>,
}
struct Job {
    actor: String, name: String, size: usize, path: String, directory: String,
    context: TerminalContext, image: bool, temporary_directory: Option<String>,
    connections: Vec<Arc<SftpSession>>, parts: Vec<Mutex<Option<[u8; 32]>>>,
    gate: RwLock<()>, finished: AtomicBool, created: Instant,
    _slot: OwnedSemaphorePermit,
}
pub struct Transfers {
    jobs: Mutex<HashMap<Uuid, Arc<Job>>>,
    pub context_directory: String,
    namespace: Option<String>,
}
pub fn quote(value: &str) -> String { format!("'{}'", value.replace('\'', "'\\''")) }
pub async fn execute(ssh: &russh::client::Handle<Verify>, command: String) -> Result<Vec<u8>> {
    let mut channel = ssh.channel_open_session().await?;
    let result = tokio::time::timeout(Duration::from_secs(8), async {
        channel.exec(true, command).await?;
        let mut output = Vec::new();
        while let Some(message) = channel.wait().await {
            match message {
                ChannelMsg::Data {data} => { ensure!(output.len() + data.len() < 32768, "Probe output too large"); output.extend_from_slice(&data); },
                ChannelMsg::ExitStatus {exit_status} => ensure!(exit_status == 0, "Probe unavailable"),
                ChannelMsg::Failure => bail!("Probe unavailable"),
                ChannelMsg::Close => break,
                _ => {},
            }
        }
        Ok(output)
    }).await;
    let _ = channel.close().await;
    result.context("Probe timed out")?
}
pub(super) async fn sftp(ssh: &russh::client::Handle<Verify>) -> Result<Arc<SftpSession>> {
    let channel = ssh.channel_open_session().await?;
    channel.request_subsystem(true, "sftp").await?;
    Ok(Arc::new(SftpSession::new(channel.into_stream()).await.context("Enable SFTP on this SSH server for terminal file access")?))
}
// A cancelled begin request must not leave a half-created remote artifact.
struct PendingFile { connection: Arc<SftpSession>, path: Option<String>, directory: Option<String>, armed: bool }
impl Drop for PendingFile {
    fn drop(&mut self) {
        if !self.armed { return; }
        let connection = self.connection.clone();
        let path = self.path.take(); let directory = self.directory.take();
        tokio::spawn(async move {
            let _ = tokio::time::timeout(Duration::from_secs(10), async {
                if let Some(path) = path { let _ = connection.remove_file(path).await; }
                if let Some(directory) = directory { let _ = connection.remove_dir(directory).await; }
            }).await;
        });
    }
}
impl Transfers {
    pub fn new(namespace: Option<String>) -> Self {
        Self { jobs: Mutex::default(), context_directory: format!("/tmp/.porthub-terminal-{}", Uuid::new_v4()), namespace }
    }
    pub async fn context(&self, ssh: &russh::client::Handle<Verify>) -> TerminalContext {
        let command = format!("python3 -c {} {} {}", quote(include_str!("terminal-context.py")), quote(&self.context_directory), quote(self.namespace.as_deref().unwrap_or("")));
        execute(ssh, command).await.ok().and_then(|bytes| serde_json::from_slice(&bytes).ok()).unwrap_or_default()
    }
    pub async fn handle(&self, ssh: &russh::client::Handle<Verify>, actor: String, command: Command) -> Result<Value> {
        match command {
            Command::Workspace(op) => super::workspace::perform(self, ssh, op).await,
            Command::Begin(begin) => self.begin(ssh, actor, begin).await,
            Command::Chunk(id, part, bytes) => {
                let job = self.job(id, &actor).await?;
                let _gate = job.gate.read().await;
                ensure!(!job.finished.load(Ordering::Acquire), "Upload already finished");
                let expected = job.size.saturating_sub(part.saturating_mul(CHUNK)).min(CHUNK);
                ensure!(part < job.parts.len() && bytes.len() == expected, "Invalid upload chunk");
                let mut completed = job.parts[part].lock().await;
                let digest: [u8; 32] = Sha256::digest(&bytes).into();
                if let Some(previous) = *completed { ensure!(previous == digest, "Chunk content changed"); return Ok(json!({"accepted":true})); }
                let connection = &job.connections[part % job.connections.len()];
                let mut file = connection.open_with_flags(&job.path, OpenFlags::WRITE).await?;
                file.seek(std::io::SeekFrom::Start((part * CHUNK) as u64)).await?;
                file.write_all(&bytes).await?;
                file.flush().await?;
                file.close().await?;
                *completed = Some(digest);
                Ok(json!({"accepted":true}))
            },
            Command::Finish(id) => self.finish(ssh, id, &actor).await,
            Command::Cancel(id) => {
                let job = self.job(id, &actor).await?;
                self.jobs.lock().await.remove(&id);
                job.remove().await;
                Ok(json!({"cancelled":true}))
            },
        }
    }
    async fn job(&self, id: Uuid, actor: &str) -> Result<Arc<Job>> {
        self.jobs.lock().await.get(&id).filter(|job| job.actor == actor).cloned().context("Upload unavailable")
    }
    async fn begin(&self, ssh: &russh::client::Handle<Verify>, actor: String, begin: Begin) -> Result<Value> {
        ensure!(valid_name(&begin.name) && begin.size <= LIMIT, "Use a valid filename and a file no larger than 50 MB");
        let slot = SLOTS.clone().try_acquire_owned().context("Uploads are busy. Try again shortly")?;
        let mut jobs = self.jobs.lock().await;
        ensure!(jobs.len() < 4, "Four uploads are active or awaiting temporary-image expiry");
        let context = if begin.explorer {
            ensure!(begin.directory.is_some(), "Choose an explorer directory");
            TerminalContext::default()
        } else {
            self.context(ssh).await
        };
        let directory = begin.directory.or_else(|| context.directory.clone()).context("DIRECTORY_REQUIRED: Choose a folder on this SSH host; its current terminal directory could not be identified.")?;
        ensure!(directory.starts_with('/') && !directory.chars().any(char::is_control), "Enter an absolute remote directory");
        let extension = begin.name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
        let image = context.application.is_some() && matches!(extension.as_str(), "png" | "jpg" | "jpeg" | "webp" | "gif");
        let connection = sftp(ssh).await?;
        let directory = connection.canonicalize(&directory).await.context("Upload directory is unavailable")?;
        ensure!(connection.metadata(&directory).await?.is_dir(), "Choose a directory");
        let home = connection.canonicalize(".").await?;
        let uid = connection.metadata(&home).await?.uid;
        let now = chrono::Utc::now().timestamp().max(0) as u64;
        for entry in connection.read_dir(&directory).await? {
            let attrs = entry.metadata();
            if entry.file_name().strip_prefix(".porthub-upload-").is_some_and(|id| Uuid::parse_str(id).is_ok())
                && attrs.is_regular() && uid.is_some() && attrs.uid == uid
                && attrs.mtime.is_some_and(|at| now.saturating_sub(at.into()) > 3600) {
                let _ = connection.remove_file(entry.path()).await;
            }
        }
        let mut pending = PendingFile { connection: connection.clone(), path: None, directory: None, armed: true };
        let temporary_directory = if image {
            let dir = format!("/tmp/.porthub-paste-{}", Uuid::new_v4());
            pending.directory = Some(dir.clone());
            connection.create_dir(&dir).await?;
            if let Err(error) = connection.set_metadata(&dir, FileAttributes {permissions:Some(0o700), ..Default::default()}).await {
                let _ = connection.remove_dir(&dir).await; return Err(error.into());
            }
            Some(dir)
        } else { None };
        let id = Uuid::new_v4();
        let path = match &temporary_directory {
            Some(dir) => format!("{dir}/.porthub-paste-{id}.{extension}"),
            None => format!("{directory}/.porthub-upload-{id}"),
        };
        pending.path = Some(path.clone());
        let file = connection.open_with_flags_and_attributes(&path, OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::EXCLUDE,
            FileAttributes { permissions:Some(0o600), ..Default::default() }).await;
        match file {
            Ok(file) => { file.close().await?; },
            Err(error) => { if let Some(dir) = &temporary_directory { let _ = connection.remove_dir(dir).await; } return Err(error.into()); },
        }
        // Four logical SFTP connections share the authenticated SSH transport.
        let mut connections = vec![connection];
        for _ in 1..4 { if let Ok(next) = sftp(ssh).await { connections.push(next); } }
        let result = json!({"id":id,"chunkSize":CHUNK,"parallel":connections.len(),"directory":directory,"attachment":image,"application":context.application});
        jobs.insert(id, Arc::new(Job { actor, name:begin.name, size:begin.size, path, directory, context, image, temporary_directory,
            connections, parts:(0..begin.size.div_ceil(CHUNK)).map(|_|Mutex::new(None)).collect(),
            gate:RwLock::new(()), finished:AtomicBool::new(false), created:Instant::now(), _slot:slot }));
        pending.armed = false;
        Ok(result)
    }
    async fn finish(&self, ssh: &russh::client::Handle<Verify>, id: Uuid, actor: &str) -> Result<Value> {
        let job = self.job(id, actor).await?;
        let _gate = job.gate.write().await;
        ensure!(!job.finished.load(Ordering::Acquire), "Upload already finished");
        for part in &job.parts { ensure!(part.lock().await.is_some(), "Upload is incomplete"); }
        let sftp = &job.connections[0];
        ensure!(sftp.metadata(&job.path).await?.size == Some(job.size as u64), "Uploaded size does not match");
        if job.image {
            let mut file = sftp.open(&job.path).await?;
            let mut header = vec![0; job.size.min(1024 * 1024)];
            file.read_exact(&mut header).await?;
            file.close().await?;
            super::image_paste::extension(&header)?;
            let current = self.context(ssh).await;
            let attach = current.identity.is_some() && current.identity == job.context.identity && current.application == job.context.application;
            job.finished.store(true, Ordering::Release);
            // Keep only the cleanup connection while the attachment awaits expiry.
            for connection in job.connections.iter().skip(1) { let _ = connection.close().await; }
            return Ok(json!({"path":job.path,"attach":attach,"temporary":true}));
        }
        for suffix in 0..100 {
            let name = collision_name(&job.name, suffix);
            let destination = format!("{}/{}", job.directory, name);
            if sftp.symlink_metadata(&destination).await.is_ok() { continue; }
            // SSH_FXP_RENAME (not the overwrite-capable POSIX extension) refuses existing destinations.
            match sftp.rename(&job.path, &destination).await {
                Ok(()) => {
                    job.finished.store(true, Ordering::Release);
                    self.jobs.lock().await.remove(&id);
                    return Ok(json!({"path":destination,"attach":false,"temporary":false}));
                },
                Err(error) => { if sftp.symlink_metadata(&destination).await.is_err() { return Err(error.into()); } },
            }
        }
        bail!("Too many files with this name")
    }
    pub async fn expire(&self, all: bool) {
        let expired = {
            let mut jobs = self.jobs.lock().await;
            let ids: Vec<_> = jobs.iter().filter(|(_,job)| all || job.created.elapsed() > Duration::from_secs(600)).map(|(id,_)|*id).collect();
            ids.into_iter().filter_map(|id| jobs.remove(&id)).collect::<Vec<_>>()
        };
        for job in expired { job.remove().await; }
    }
}
impl Job {
    async fn remove(&self) {
        let _gate = self.gate.write().await;
        self.finished.store(true, Ordering::Release);
        let _ = self.connections[0].remove_file(&self.path).await;
        if let Some(dir) = &self.temporary_directory { let _ = self.connections[0].remove_dir(dir).await; }
    }
}
fn valid_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && name.len() <= 240 && !name.contains(['/', '\\']) && !name.chars().any(char::is_control)
}
fn collision_name(name: &str, suffix: usize) -> String {
    if suffix == 0 { return name.to_owned(); }
    match name.rsplit_once('.').filter(|(stem,_)|!stem.is_empty()) {
        Some((stem,extension)) => format!("{stem} ({suffix}).{extension}"),
        None => format!("{name} ({suffix})"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn upload_names_cannot_escape_the_selected_directory() {
        for name in ["", ".", "..", "../key", "a/b", "a\\b", "line\nfeed", "nul\0byte"] { assert!(!valid_name(name)); }
        assert!(valid_name("report 2026 (final).pdf"));
        assert!(valid_name("image 🔐.png"));
        assert_eq!(collision_name("archive.tar.gz", 2), "archive.tar (2).gz");
        assert_eq!(collision_name(".env", 1), ".env (1)");
    }
}
