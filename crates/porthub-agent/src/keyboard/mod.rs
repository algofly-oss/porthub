//! Optional desktop module of the existing PortHub executable. Its service
//! broker owns authentication; this module runs as the logged-in OS user.
mod broker;
#[cfg(target_os = "linux")]
mod desktop;
#[cfg(target_os = "linux")]
mod linux_refresh;
mod direct;
mod input;
#[cfg(target_os = "macos")]
mod macos_pointer;
mod startup;
#[cfg(target_os = "linux")]
mod uinput;
#[cfg(windows)]
mod windows_desktop;
#[cfg(windows)]
mod windows_refresh;
use anyhow::{ensure, Context, Result};
pub(crate) use broker::serve;
use porthub_components::keyboard::{Ack, Command, Input};
use serde_json::{json, Value};
use std::{
    collections::VecDeque,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio_util::sync::CancellationToken;
#[derive(clap::Args)]
pub struct Args {
    #[arg(long, global = true)]
    pub user: bool,
    #[arg(long, global = true)]
    pub registration: Option<String>,
    #[command(subcommand)]
    pub command: Option<Action>,
}
#[derive(clap::Subcommand)]
pub enum Action {
    Enable,
    Disable,
    Status,
    /// Check this executable's macOS Accessibility access without sending input.
    Permissions {
        /// Ask macOS to show its permission prompt when access is missing.
        #[arg(long)]
        request: bool,
    },
    #[command(hide = true)]
    Run,
    #[command(hide = true)]
    Startup,
}
fn registration_layouts(user: bool) -> Result<Vec<crate::service::Layout>> {
    Ok(if user {
        vec![crate::service::Layout::user()?]
    } else {
        let mut layouts = vec![crate::service::Layout::system()?];
        // Windows has system registrations only. An unavailable optional user
        // layout must not abort selection of its valid system registration.
        if let Ok(layout) = crate::service::Layout::user() {
            layouts.push(layout);
        }
        layouts
    })
}
/// Readable registration metadata selects the credential-free broker only.
pub(crate) fn registration(
    user: bool,
    selector: Option<&str>,
) -> Result<(crate::service::Layout, String)> {
    select_registration(registration_layouts(user)?, selector)
}
fn select_registration(layouts: Vec<crate::service::Layout>, selector: Option<&str>) -> Result<(crate::service::Layout, String)> {
    let mut found = Vec::new();
    for layout in layouts {
        if let Ok(rows) = crate::service::readable::list(&layout) {
            for row in rows.into_iter().filter(|r| !r.private && r.enabled) {
                if selector.is_none_or(|s| row.id.starts_with(s) || row.machine_id.starts_with(s)) {
                    found.push((layout.clone(), row));
                }
            }
        }
    }
    if selector.is_none() && found.len() > 1 {
        let preferred: Vec<_> = found
            .iter()
            .enumerate()
            .filter(|(_, (_, r))| {
                url::Url::parse(&r.gateway)
                    .ok()
                    .and_then(|u| u.host_str().map(str::to_owned))
                    .as_deref()
                    == Some("porthub.algofly.in")
            })
            .map(|(i, _)| i)
            .collect();
        if preferred.len() == 1 {
            let (layout, row) = found.swap_remove(preferred[0]);
            return Ok((layout, row.id));
        }
    }
    ensure!(
        found.len() == 1,
        "Choose a unique registration with --registration; use porthub ls to see enrolled machines"
    );
    let (layout, row) = found.pop().unwrap();
    Ok((layout, row.id))
}
pub async fn run(args: Args, cancel: CancellationToken) -> Result<()> {
    match args.command.unwrap_or(Action::Status) {
        Action::Permissions { request } => input::permissions(request),
        Action::Startup => {
            #[cfg(windows)]
            windows_desktop::background();
            #[cfg(target_os = "linux")]
            if args.registration.is_none() && desktop::start() {
                return Ok(());
            }
            Box::pin(run(
                Args {
                    command: Some(Action::Run),
                    ..args
                },
                cancel,
            ))
            .await
        }
        Action::Run => {
            #[cfg(windows)]
            windows_desktop::interactive()?;
            if args.registration.is_none() {
                return startup::supervise(registration_layouts(args.user)?, cancel).await;
            }
            let (layout, id) = registration(args.user, args.registration.as_deref())?;
            run_registration(layout, id, cancel).await
        }

        action => {
            let enabled = match action {
                Action::Enable => Some(true),
                Action::Disable => Some(false),
                _ => None,
            };
            crate::features::run(crate::features::Args {
                user: args.user,
                registration: args.registration.clone(),
                command: enabled.map(|on| {
                    if on {
                        crate::features::Action::Enable {
                            feature: crate::features::Feature::Keyboard,
                        }
                    } else {
                        crate::features::Action::Disable {
                            feature: crate::features::Feature::Keyboard,
                        }
                    }
                }),
            })
            .await?;
            if enabled == Some(true) {
                let executable = stable_cli(args.user)?;
                install_desktop(&executable, args.user)?;
                spawn(&executable, args.user, args.registration.as_deref())?;
            }
            Ok(())
        }
    }
}
async fn run_registration(
    layout: crate::service::Layout,
    id: String,
    cancel: CancellationToken,
) -> Result<()> {
    let root = directories::ProjectDirs::from("dev", "porthub", "porthub")
        .context("Cannot locate desktop state")?
        .data_local_dir()
        .join("keyboard");
    let _lease = desktop_lease(&root, &id)?;
    #[cfg(any(target_os = "linux", windows))]
    let _media = {
        let layout = layout.clone();
        let id = id.clone();
        let media_cancel = cancel.clone();
        tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
            if let Err(error) = crate::media::host::run(layout, id, media_cancel).await {
                tracing::debug!(reason=%error,"Desktop media host unavailable");
            }
        }))
    };
    loop {
        let result = session(&layout, &id, cancel.clone()).await;
        if let Err(error) = result {
            tracing::debug!(reason=%error,"Desktop VKeyboard reconnecting");
        }
        if crate::service::readable::list(&layout)
            .ok()
            .is_some_and(|rows| {
                rows.iter()
                    .any(|row| row.id == id && row.state == "uninstalled")
            })
        {
            return Ok(());
        }
        if cancel.is_cancelled() {
            return Ok(());
        }
        tokio::select! {_=cancel.cancelled()=>return Ok(()),_=tokio::time::sleep(Duration::from_secs(5))=>{}}
    }
}

fn desktop_lease(root: &Path, id: &str) -> Result<std::fs::File> {
    crate::service::directory(root, true).with_context(|| {
        format!(
            "Cannot create VKeyboard desktop state at {}",
            root.display()
        )
    })?;
    use fs2::FileExt;
    let lease = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(root.join(format!("{id}.lock")))?;
    lease
        .try_lock_exclusive()
        .context("VKeyboard module is already running for this desktop registration")?;
    Ok(lease)
}

fn stable_cli(user: bool) -> Result<PathBuf> {
    let current = std::env::current_exe()?.canonicalize()?;
    for path in [
        crate::bootstrap::cli_path(user, None)?,
        crate::bootstrap::cli_path(!user, None)?,
    ] {
        if path.canonicalize().ok().as_ref() == Some(&current) {
            return Ok(path);
        }
    }
    Ok(current)
}
// macOS grants Accessibility to an executable's signing identity. Retain an
// explicitly pinned, checksum-valid managed helper across CLI updates.
#[cfg(target_os = "macos")]
fn pinned_desktop(user: bool) -> Option<PathBuf> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let base = directories::BaseDirs::new()?;
    let directory = if !user && rustix::process::geteuid().is_root() {
        PathBuf::from("/Library/LaunchAgents")
    } else {
        base.home_dir().join("Library/LaunchAgents")
    };
    let file = directory.join("in.porthub.keyboard.plist");
    let output = std::process::Command::new("/usr/bin/plutil")
        .args(["-extract", "ProgramArguments", "json", "-o", "-"])
        .arg(file)
        .output()
        .ok()?;
    if !output.status.success() || output.stdout.len() > 8192 {
        return None;
    }
    let arguments: Vec<String> = serde_json::from_slice(&output.stdout).ok()?;
    if !(arguments.len() == 3 || arguments.len() == 4 && arguments[3] == "--user")
        || arguments[1] != "keyboard"
        || arguments[2] != "run"
    {
        return None;
    }
    let path = PathBuf::from(&arguments[0]);
    let directory = path.parent()?;
    let root = directory.parent()?;
    let allowed = [
        crate::service::Layout::system().ok()?.releases,
        crate::service::Layout::user().ok()?.releases,
    ];
    let hash = directory.file_name()?.to_str()?;
    if path.file_name()? != "porthub"
        || !allowed.iter().any(|candidate| candidate == root)
        || hash.len() != 64
        || !hash.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    let metadata = std::fs::symlink_metadata(&path).ok()?;
    if !metadata.is_file() || metadata.len() > 256 * 1024 * 1024 {
        return None;
    }
    let mut input = std::fs::File::open(&path).ok()?;
    let mut digest = Sha256::new();
    let mut bytes = [0; 65536];
    loop {
        let n = input.read(&mut bytes).ok()?;
        if n == 0 {
            break;
        }
        digest.update(&bytes[..n]);
    }
    (format!("{:x}", digest.finalize()) == hash).then_some(path)
}
fn spawn(executable: &Path, user: bool, registration: Option<&str>) -> Result<()> {
    #[cfg(target_os = "macos")]
    let retained = pinned_desktop(user);
    #[cfg(target_os = "macos")]
    let executable = retained.as_deref().unwrap_or(executable);
    let mut command = std::process::Command::new(executable);
    command.args(["keyboard", "run"]);
    if user {
        command.arg("--user");
    }
    if let Some(id) = registration {
        command.args(["--registration", id]);
    }
    command
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000008);
    }
    command
        .spawn()
        .context("Cannot start desktop VKeyboard module")?;
    Ok(())
}
/// Register desktop startup while installing the same CLI. Never resets policy.
/// Headless services have no clipboard and do not initialize native input.
pub(crate) fn install_desktop(executable: &Path, user: bool) -> Result<()> {
    let path = executable.to_str().context("Invalid CLI path")?;
    ensure!(!path.contains(['\n', '\r', '\0']), "Invalid CLI path");
    #[cfg(target_os = "linux")]
    desktop::install(executable, user)?;
    #[cfg(target_os = "macos")]
    {
        let base = directories::BaseDirs::new().context("No user directory")?;
        let root = if !user && rustix::process::geteuid().is_root() {
            PathBuf::from("/Library/LaunchAgents")
        } else {
            base.home_dir().join("Library/LaunchAgents")
        };
        std::fs::create_dir_all(&root)?;
        let retained = pinned_desktop(user);
        let retained = retained.as_deref().unwrap_or(executable);
        let xml = retained
            .to_str()
            .context("Invalid desktop executable path")?
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;");
        std::fs::write(root.join("in.porthub.keyboard.plist"),format!("<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>Label</key><string>in.porthub.keyboard</string><key>ProgramArguments</key><array><string>{xml}</string><string>keyboard</string><string>run</string>{}</array><key>RunAtLoad</key><true/><key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict><key>ThrottleInterval</key><integer>5</integer></dict></plist>",if user{"<string>--user</string>"}else{""}))?;
    }
    #[cfg(windows)]
    windows_desktop::install(executable)?;
    Ok(())
}
async fn write<S: tokio::io::AsyncWrite + Unpin>(stream: &mut S, value: &Value) -> Result<()> {
    stream.write_all(format!("{value}\n").as_bytes()).await?;
    Ok(())
}
struct Worker {
    send: std::sync::mpsc::SyncSender<(Command, tokio::sync::oneshot::Sender<Result<()>>)>,
}
impl Worker {
    fn start() -> Self {
        let (tx, rx) = std::sync::mpsc::sync_channel::<(
            Command,
            tokio::sync::oneshot::Sender<Result<()>>,
        )>(16);
        std::thread::Builder::new()
            .name("porthub-desktop-input".into())
            .spawn(move || {
                let mut desktop: Option<input::Desktop> = None;
                loop {
                    let incoming = if desktop.as_ref().is_some_and(|d| d.has_held()) {
                        rx.recv_timeout(Duration::from_secs(1))
                    } else {
                        rx.recv()
                            .map_err(|_| std::sync::mpsc::RecvTimeoutError::Disconnected)
                    };
                    match incoming {
                        Ok((command, reply)) => {
                            let result = (|| {
                                if matches!(command, Command::ReleaseAll {}) {
                                    if let Some(d) = &mut desktop {
                                        d.release();
                                    }
                                    return Ok(());
                                }
                                if desktop.is_none() {
                                    desktop = Some(input::Desktop::new()?);
                                }
                                desktop.as_mut().unwrap().execute(&command)
                            })();
                            let _ = reply.send(result);
                        }
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                            if let Some(d) = &mut desktop {
                                d.deadman();
                            }
                        }
                        Err(_) => break,
                    }
                }
            })
            .expect("desktop input worker");
        Self { send: tx }
    }
    async fn execute(&self, command: Command) -> Result<()> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.send
            .try_send((command, tx))
            .context("Desktop input queue is full")?;
        rx.await.context("Desktop input worker stopped")?
    }
}
async fn session(
    layout: &crate::service::Layout,
    registration: &str,
    cancel: CancellationToken,
) -> Result<()> {
    let mut stream = crate::exposure_broker::connect_stream(layout, registration).await?;
    write(&mut stream, &json!({"operation":"keyboard_host"})).await?;
    let mut local = BufReader::new(stream);
    let mut pending = Vec::new();
    let mut active: Option<String> = None;
    let mut direct: Option<direct::Direct> = None;
    let mut allow_direct = false;
    let mut worker: Option<Worker> = None;
    let mut seen = VecDeque::<Ack>::new();
    let mut window = Instant::now();
    let mut count = 0;
    loop {
        let direct_read = async {
            match &mut direct {
                Some(d) => d.next().await,
                None => std::future::pending().await,
            }
        };
        let message = tokio::select! {
            _=cancel.cancelled()=>break,
            bytes=broker::line(&mut local, &mut pending)=>serde_json::from_slice::<Value>(&bytes?)?,
            bytes=direct_read=>match bytes{Ok(bytes)=>{
                let input:Input=serde_json::from_slice(&bytes)?;json!({"type":"input","session":active,"input":input})
            },Err(error)=>{tracing::debug!(reason=%error,"Local VKeyboard path failed; using relay");direct=None;continue;}}
        };
        match message["type"].as_str() {
            Some("policy") => allow_direct = message["direct"] == true,
            Some("ping") => write(local.get_mut(), &json!({"type":"pong"})).await?,
            Some("disabled") => anyhow::bail!("VKeyboard disabled locally"),
            Some("error") => anyhow::bail!("Keyboard gateway unavailable"),
            Some("start") => {
                direct = None;
                if let Some(w) = &worker {
                    let _ = w.execute(Command::ReleaseAll {}).await;
                }
                active = message["session"].as_str().map(str::to_owned);
                seen.clear();
                if worker.is_none() {
                    worker = Some(Worker::start());
                }
            }
            Some("stop") if message["session"].as_str() == active.as_deref() => {
                direct = None;
                if let Some(w) = &worker {
                    let _ = w.execute(Command::ReleaseAll {}).await;
                }
                active = None;
                seen.clear();
            }
            Some("input")
                if active.is_some() && message["session"].as_str() == active.as_deref() =>
            {
                let input: Input = serde_json::from_value(message["input"].clone())?;
                input.validate()?;
                if window.elapsed() > Duration::from_secs(1) {
                    window = Instant::now();
                    count = 0;
                }
                count += 1;
                ensure!(count <= 200, "Desktop input rate exceeded");
                let ack = if let Some(previous) = seen.iter().find(|a| a.id == input.id) {
                    previous.clone()
                } else {
                    let result = worker
                        .as_ref()
                        .context("Desktop input session unavailable")?
                        .execute(input.command)
                        .await;
                    let ack = Ack {
                        id: input.id,
                        ok: result.is_ok(),
                        error: result
                            .err()
                            .map(|e| e.to_string().chars().take(300).collect()),
                    };
                    seen.push_back(ack.clone());
                    if seen.len() > 4096 {
                        seen.pop_front();
                    }
                    ack
                };
                let value = json!({"type":"ack","session":active,"ack":ack});
                if let Some(d) = &mut direct {
                    if d.send(value.to_string().as_bytes()).await.is_err() {
                        direct = None;
                    }
                }
                write(local.get_mut(), &value).await?;
            }
            Some("direct_offer")
                if active.is_some() && message["session"].as_str() == active.as_deref() =>
            {
                if !allow_direct || direct.is_some() {
                    write(
                        local.get_mut(),
                        &json!({"type":"direct_unavailable","session":active}),
                    )
                    .await?;
                    continue;
                }
                let offer = message["description"]
                    .as_str()
                    .context("Missing local connection offer")?;
                match direct::Direct::answer(offer).await {
                    Ok((connection, answer)) => {
                        direct = Some(connection);
                        write(
                            local.get_mut(),
                            &json!({"type":"direct_answer","session":active,"description":answer}),
                        )
                        .await?;
                    }
                    Err(_) => {
                        write(
                            local.get_mut(),
                            &json!({"type":"direct_unavailable","session":active}),
                        )
                        .await?
                    }
                }
            }
            _ => {}
        }
    }
    if let Some(w) = worker.take() {
        let _ = w.execute(Command::ReleaseAll {}).await;
    }
    Ok(())
}

#[cfg(target_os="linux")]
pub(crate) async fn refresh_after_update(layout:&crate::service::Layout,executable:&Path,profiles:&[PathBuf],cli:Option<&Path>)->Result<()> {
    linux_refresh::refresh(layout,executable,profiles,cli).await
}

#[cfg(windows)]
pub(crate) async fn refresh_after_update(layout:&crate::service::Layout,executable:&Path,profiles:&[PathBuf],_cli:Option<&Path>)->Result<()> {
    windows_refresh::refresh(layout,executable,profiles).await
}

#[cfg(windows)]
pub(crate) fn refresh_accounts(layout:&crate::service::Layout,profiles:&[PathBuf])->Result<Vec<String>> {
    windows_refresh::grants(layout,profiles)
}
