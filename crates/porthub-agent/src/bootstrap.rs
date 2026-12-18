//! Native bootstrap from an authenticated, expiring installer capability.
//! Network errors never include bearer URLs; source credentials are rolled back
//! when service activation fails. No shell or downloader is invoked here.
use crate::{
    profile::{self, Lease, Profile},
    service::{self, Layout, Manager, Spec},
};
use anyhow::{Context, Result};
use serde::Deserialize;
use std::{
    env,
    path::{Path, PathBuf},
    time::Duration,
};
#[cfg(unix)]
use std::{fs, io::Write};
use tokio_util::sync::CancellationToken;
#[derive(Deserialize)]
struct Enrollment {
    format_version: u32,
    profile: Profile,
}
pub async fn fetch(link: &str, insecure: bool, cancel: &CancellationToken) -> Result<Profile> {
    fetch_for_install(link, insecure, cancel, None).await
}

pub async fn fetch_for_install(
    link: &str,
    insecure: bool,
    cancel: &CancellationToken,
    layout: Option<&Layout>,
) -> Result<Profile> {
    let url = url::Url::parse(link).map_err(|_| anyhow::anyhow!("invalid bootstrap URL"))?;
    anyhow::ensure!(
        (url.scheme() == "https" || insecure && url.scheme() == "http")
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none(),
        "bootstrap requires an HTTPS URL without credentials or fragment"
    );
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(20))
        .build()?;
    let request = async {
        let mut request = client
            .get(url)
            .header(reqwest::header::ACCEPT, "application/json");
        if let Some(layout) = layout {
            request = crate::device::sign(request, &crate::device::provision(layout)?)?;
        }
        let mut response = request
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("bootstrap gateway unavailable"))?;
        anyhow::ensure!(
            response.status().is_success(),
            "bootstrap request rejected (HTTP {})",
            response.status().as_u16()
        );
        let id = response
            .headers()
            .get("x-porthub-machine-id")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| anyhow::anyhow!("bootstrap response interrupted"))?
        {
            anyhow::ensure!(
                bytes.len() + chunk.len() <= 65_536,
                "bootstrap response exceeds size limit"
            );
            bytes.extend_from_slice(&chunk);
        }
        let mut enrollment: Enrollment = serde_json::from_slice(&bytes)
            .map_err(|_| anyhow::anyhow!("invalid bootstrap response"))?;
        anyhow::ensure!(
            enrollment.format_version == 1 && enrollment.profile.machine_id == id,
            "bootstrap identity mismatch"
        );
        // A remote response cannot opt the client into plaintext credentials.
        enrollment.profile.allow_insecure_http_for_tests = insecure;
        enrollment.profile.validate()?;
        Ok(enrollment.profile)
    };
    tokio::select! { biased; _=cancel.cancelled()=>anyhow::bail!("bootstrap cancelled"), result=request=>result }
}
struct Source {
    path: PathBuf,
    previous: Option<Vec<u8>>,
    _lease: Lease,
    committed: bool,
}
impl Source {
    #[cfg(not(any(unix, windows)))]
    fn save(_: &Profile, _: &Path) -> Result<Self> {
        anyhow::bail!("native credential protection for this platform is not ready")
    }
    #[cfg(any(unix, windows))]
    fn save(profile: &Profile, path: &Path) -> Result<Self> {
        #[cfg(windows)]
        {
            anyhow::ensure!(crate::service::windows_acl::is_managed(path),
                "Windows enrollment credentials must use the protected PortHub data directory; omit --profile");
            crate::service::directory(
                path.parent()
                    .context("enrollment profile requires a parent")?,
                true,
            )?;
        }
        let lease = Lease::acquire(path)?;
        let previous = match std::fs::symlink_metadata(path) {
            Ok(_) => {
                let existing = Profile::load(path)?;
                anyhow::ensure!(
                    service::identity(&existing) == service::identity(profile),
                    "profile belongs to a different enrollment"
                );
                Some(profile::read_private(path)?)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        let saved = Self {
            path: path.into(),
            previous,
            _lease: lease,
            committed: false,
        };
        profile::write_private(
            path,
            &serde_json::to_vec_pretty(profile)?,
            saved.previous.is_some(),
        )?;
        // Keep rollback armed until the caller completes activation.
        Ok(saved)
    }
    fn restore(&mut self) -> Result<()> {
        if self.committed {
            return Ok(());
        }
        if let Some(bytes) = &self.previous {
            profile::write_private(&self.path, bytes, true)?;
        } else {
            match std::fs::remove_file(&self.path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        self.committed = true;
        Ok(())
    }
}
impl Drop for Source {
    fn drop(&mut self) {
        if !self.committed && self.restore().is_err() {
            tracing::warn!("bootstrap source rollback failed");
        }
    }
}
pub fn save(mut profile: Profile, path: &Path) -> Result<()> {
    profile.validate()?;
    let mut source = Source::save(&profile, path)?;
    source.committed = true;
    Ok(())
}
pub async fn install(
    profile: Profile,
    path: Option<&Path>,
    layout: &Layout,
    executable: &Path,
    manager: &dyn Manager,
) -> Result<Spec> {
    install_published(profile, path, layout, executable, manager, None).await
}
pub fn cli_path(user: bool, bin_directory: Option<&Path>) -> Result<PathBuf> {
    let directory = if let Some(directory) = bin_directory {
        directory.into()
    } else if cfg!(windows) {
        let program_files = env::var_os("ProgramFiles")
            .context("Windows Program Files directory is unavailable")?;
        PathBuf::from(program_files).join("PortHub").join("bin")
    } else if user {
        directories::BaseDirs::new()
            .context("user home directory unavailable")?
            .home_dir()
            .join(".local/bin")
    } else {
        PathBuf::from("/usr/local/bin")
    };
    anyhow::ensure!(
        directory.is_absolute(),
        "CLI bin directory must be absolute"
    );
    Ok(directory.join(if cfg!(windows) {
        "porthub.exe"
    } else {
        "porthub"
    }))
}

/// Register the CLI in the Windows machine environment or the Unix user's shell.
/// Unix system installs already publish the CLI at its configured absolute path.
pub fn register_cli_path(directory: &Path, user_install: bool) -> Result<()> {
    #[cfg(windows)]
    {
        anyhow::ensure!(
            !user_install,
            "per-user Windows service installation is not supported"
        );
        let path_key = windows_registry::LOCAL_MACHINE
            .options()
            .read()
            .write()
            .open("SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment")
            .context("cannot open the machine environment registry key")?;
        append_windows_path(&path_key, directory)?;
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            SendMessageTimeoutW, HWND_BROADCAST, SMTO_ABORTIFHUNG, WM_SETTINGCHANGE,
        };
        let environment: Vec<_> = "Environment".encode_utf16().chain(Some(0)).collect();
        let mut result = 0;
        // Best effort: applications that refresh on the standard environment
        // notification can discover the new CLI without a Windows sign-out.
        unsafe {
            SendMessageTimeoutW(
                HWND_BROADCAST,
                WM_SETTINGCHANGE,
                0,
                environment.as_ptr() as isize,
                SMTO_ABORTIFHUNG,
                1000,
                &mut result,
            );
        }
        return Ok(());
    }
    #[cfg(not(any(unix, windows)))]
    anyhow::bail!("automatic PATH registration is not available for this platform yet");
    #[cfg(unix)]
    {
        // sudo's secure_path can omit /usr/local/bin even when the login shell
        // includes it. The installer's PATH tells us nothing about other users.
        if !user_install {
            return Ok(());
        }
        let path = env::var_os("PATH").unwrap_or_default();
        if env::split_paths(&path).any(|entry| entry == directory) {
            return Ok(());
        }
        let home = directories::BaseDirs::new()
            .context("user home directory unavailable")?
            .home_dir()
            .to_owned();
        let shell = env::var("SHELL").unwrap_or_default();
        let profiles = if shell.ends_with("/zsh") {
            vec![home.join(".zprofile"), home.join(".zshrc")]
        } else if shell.ends_with("/bash") {
            let login = if home.join(".bash_profile").exists() {
                home.join(".bash_profile")
            } else {
                home.join(".profile")
            };
            vec![login, home.join(".bashrc")]
        } else {
            vec![home.join(".profile")]
        };
        for profile in profiles {
            append_path_block(&profile, directory)?;
        }
        Ok(())
    }
}

#[cfg(windows)]
fn append_windows_path(key: &windows_registry::Key, directory: &Path) -> Result<()> {
    let directory = directory
        .to_str()
        .context("CLI PATH directory must be Unicode")?;
    anyhow::ensure!(
        !directory.contains(';') && !directory.chars().any(char::is_control),
        "CLI directory cannot contain PATH separators or control characters"
    );
    let value = key
        .get_value("Path")
        .context("cannot read the machine PATH registry value")?;
    let kind = value.ty();
    let current: String = value.try_into()
        .context("machine PATH registry value must be a string")?;
    if !env::split_paths(std::ffi::OsStr::new(&current))
        .any(|entry| entry.to_string_lossy().eq_ignore_ascii_case(directory))
    {
        let mut updated = current;
        if !updated.is_empty() && !updated.ends_with(';') {
            updated.push(';');
        }
        updated.push_str(directory);
        match kind {
            windows_registry::Type::String => key.set_string("Path", updated),
            windows_registry::Type::ExpandString => key.set_expand_string("Path", updated),
            _ => unreachable!("String conversion validated the registry type"),
        }.context("cannot add PortHub to the machine PATH")?;
    }
    Ok(())
}

#[cfg(all(test, windows))]
mod windows_path_tests {
    use super::*;
    #[test]
    fn path_registration_preserves_existing_entries_and_is_case_insensitive() -> Result<()> {
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce)?;
        let name = format!(
            "Software\\PortHub\\InstallerFixture-{}",
            uuid::Uuid::from_bytes(nonce)
        );
        struct Cleanup(String);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = windows_registry::CURRENT_USER.remove_tree(&self.0);
            }
        }
        let _cleanup = Cleanup(name.clone());
        let key = windows_registry::CURRENT_USER.create(&name)?;
        for kind in [windows_registry::Type::String, windows_registry::Type::ExpandString] {
            let original = r"%SystemRoot%\System32;C:\Existing Tools";
            match kind {
                windows_registry::Type::String => key.set_string("Path", original)?,
                windows_registry::Type::ExpandString => key.set_expand_string("Path", original)?,
                _ => unreachable!(),
            }
            append_windows_path(&key, Path::new(r"C:\Program Files\PortHub\bin"))?;
            let once = key.get_value("Path")?;
            anyhow::ensure!(once.ty() == kind);
            let text: String = once.clone().try_into()?;
            anyhow::ensure!(text == r"%SystemRoot%\System32;C:\Existing Tools;C:\Program Files\PortHub\bin");
            append_windows_path(&key, Path::new(r"c:\program files\porthub\BIN"))?;
            anyhow::ensure!(key.get_value("Path")? == once, "Idempotent registration changed raw registry value");
        }
        Ok(())
    }
}

#[cfg(unix)]
fn append_path_block(profile: &Path, directory: &Path) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let directory = directory
        .to_str()
        .context("CLI directory path must be Unicode")?;
    anyhow::ensure!(
        !directory
            .chars()
            .any(|character| matches!(character, '\n' | '\r' | '\0')),
        "CLI directory contains unsupported characters"
    );
    const START: &str = "# >>> PortHub CLI PATH >>>";
    const END: &str = "# <<< PortHub CLI PATH <<<";
    if let Ok(metadata) = fs::symlink_metadata(profile) {
        anyhow::ensure!(
            metadata.is_file()
                && metadata.uid() == rustix::process::getuid().as_raw()
                && metadata.nlink() == 1
                && metadata.mode() & 0o022 == 0,
            "shell startup file is not a safe user-owned regular file"
        );
        if fs::read_to_string(profile)?.contains(START) {
            return Ok(());
        }
    }
    let quoted = format!("'{}'", directory.replace('\'', "'\\''"));
    let block = format!(
        "\n{START}\ncase \":$PATH:\" in\n  *:{quoted}:*) ;;\n  *) export PATH={quoted}:\"$PATH\" ;;\nesac\n{END}\n"
    );
    let mut options = fs::OpenOptions::new();
    options.create(true).append(true).write(true);
    options
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let mut file = options.open(profile)?;
    let metadata = file.metadata()?;
    anyhow::ensure!(
        metadata.is_file()
            && metadata.uid() == rustix::process::getuid().as_raw()
            && metadata.nlink() == 1
            && metadata.mode() & 0o022 == 0,
        "shell startup file changed during PATH registration"
    );
    file.write_all(block.as_bytes())?;
    file.sync_all()?;
    Ok(())
}
/// Refresh interactive startup after a successful native CLI transaction.
/// Existing service updates must not rewrite their live enrollment profile.
pub fn setup_published_desktop(spec: &Spec, user: bool, existing: bool) {
    // Existing Windows tasks were refreshed by the committed native transaction.
    // Fresh setup would re-register triggers/settings and start inactive tasks.
    if cfg!(windows) && existing { return; }
    if let Some(cli) = &spec.cli {
        if crate::keyboard::install_desktop(cli,user).is_err() {
            tracing::warn!("Desktop VKeyboard startup registration unavailable; use porthub keyboard enable from your desktop session");
        }
    }
}

pub async fn install_published(
    profile: Profile,
    path: Option<&Path>,
    layout: &Layout,
    executable: &Path,
    manager: &dyn Manager,
    cli: Option<&Path>,
) -> Result<Spec> {
    install_published_mode(profile, path, layout, executable, manager, cli, false).await
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub async fn install_published_adopting_cli(
    profile: Profile,
    path: Option<&Path>,
    layout: &Layout,
    executable: &Path,
    manager: &dyn Manager,
    cli: &Path,
) -> Result<Spec> {
    install_published_mode(profile, path, layout, executable, manager, Some(cli), true).await
}

async fn install_published_mode(
    mut profile: Profile,
    path: Option<&Path>,
    layout: &Layout,
    executable: &Path,
    manager: &dyn Manager,
    cli: Option<&Path>,
    adopt_existing_cli: bool,
) -> Result<Spec> {
    profile.validate()?;
    let default = if path.is_none() {
        service::directory(&layout.state, true)?;
        let parent = layout.state.join("enrollments");
        service::directory(&parent, true)?;
        Some(parent.join(format!("{}.json", service::identity(&profile))))
    } else {
        None
    };
    let path = path
        .or(default.as_deref())
        .context("bootstrap profile path missing")?;
    #[cfg(windows)]
    let existing = service::installed(layout, &service::identity(&profile))?.is_some();
    #[cfg(not(windows))]
    let existing = false;
    let mut source = Source::save(&profile, path)?;
    let install = if adopt_existing_cli {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            service::install_published_adopting_cli(
                layout,
                path,
                executable,
                manager,
                cli.context("CLI adoption path missing")?,
            )
            .await
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            anyhow::bail!("legacy CLI adoption is unavailable on this platform")
        }
    } else {
        service::install_published(layout, path, executable, manager, cli).await
    };
    match install {
        Ok(spec) => {
            source.committed = true;
            setup_published_desktop(&spec,layout.user,existing);
            Ok(spec)
        }
        Err(error) => {
            source
                .restore()
                .context("service activation failed and source profile rollback failed")?;
            Err(error)
        }
    }
}

#[cfg(all(test, unix))]
mod path_tests {
    use super::append_path_block;
    use anyhow::{ensure, Result};

    #[test]
    fn shell_path_registration_is_quoted_and_idempotent() -> Result<()> {
        let root = tempfile::tempdir()?;
        let profile = root.path().join(".bashrc");
        let directory = root.path().join("user bin");
        append_path_block(&profile, &directory)?;
        append_path_block(&profile, &directory)?;
        let content = std::fs::read_to_string(profile)?;
        ensure!(content.matches("# >>> PortHub CLI PATH >>>").count() == 1);
        ensure!(content.contains("export PATH='"));
        ensure!(content.contains("user bin"));
        ensure!(content.contains("case \":$PATH:\" in"));
        Ok(())
    }
}
