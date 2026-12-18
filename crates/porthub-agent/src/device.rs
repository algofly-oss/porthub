//! Machine-local signing identity. Never include the seed in an exported profile.
use crate::{
    profile,
    service::{self, Layout},
};
use anyhow::{Context, Result};
use porthub_mesh::device_proof::{Identity, HEADER};
use std::{
    fs,
    time::{SystemTime, UNIX_EPOCH},
};

#[cfg(target_os = "linux")]
fn hardware() -> Result<Vec<u8>> {
    // Ignore bridges, tunnels, veth, loopback and randomized Wi-Fi addresses.
    // EC2 ENA exposes its permanent address under the physical PCI device.
    let mut macs = Vec::new();
    for entry in fs::read_dir("/sys/class/net")? {
        let nic = entry?.path();
        if !nic.join("device").exists()
            || nic.join("wireless").exists()
            || fs::read_to_string(nic.join("addr_assign_type"))
                .unwrap_or_default()
                .trim()
                != "0"
        {
            continue;
        }
        let mac = fs::read_to_string(nic.join("address"))?;
        if mac.trim().len() == 17 && mac.trim() != "00:00:00:00:00:00" {
            macs.push(mac.trim().to_owned())
        }
    }
    macs.sort();
    let uuid = fs::read_to_string("/sys/class/dmi/id/product_uuid").unwrap_or_default();
    let system = fs::read_to_string("/etc/machine-id").unwrap_or_default();
    anyhow::ensure!(
        !macs.is_empty() || !uuid.trim().is_empty() || !system.trim().is_empty(),
        "no device identity available"
    );
    Ok(format!(
        "linux-v1\n{}\n{}\n{}",
        system.trim(),
        uuid.trim(),
        macs.join(",")
    )
    .into_bytes())
}

#[cfg(target_os = "macos")]
fn hardware() -> Result<Vec<u8>> {
    let result = std::process::Command::new("/usr/sbin/ioreg")
        .args(["-rd1", "-c", "IOPlatformExpertDevice"])
        .output()?;
    let text = String::from_utf8(result.stdout)?;
    let uuid = text
        .lines()
        .find(|s| s.contains("\"IOPlatformUUID\""))
        .and_then(|s| s.split_once('='))
        .context("missing platform UUID")?
        .1
        .trim();
    anyhow::ensure!(uuid.len() >= 36, "invalid platform UUID");
    Ok(uuid.as_bytes().to_vec())
}

#[cfg(windows)]
fn hardware() -> Result<Vec<u8>> {
    let output = std::process::Command::new(
        std::path::PathBuf::from(std::env::var_os("SystemRoot").context("missing SystemRoot")?)
            .join("System32/reg.exe"),
    )
    .args([
        "query",
        r"HKLM\SOFTWARE\Microsoft\Cryptography",
        "/v",
        "MachineGuid",
        "/reg:64",
    ])
    .output()?;
    let text = String::from_utf8_lossy(&output.stdout);
    let guid = text
        .split_whitespace()
        .last()
        .context("missing MachineGuid")?;
    anyhow::ensure!(
        output.status.success() && guid.len() == 36,
        "invalid MachineGuid"
    );
    Ok(guid.as_bytes().to_vec())
}
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn hardware() -> Result<Vec<u8>> {
    anyhow::bail!("unsupported device binding platform")
}

fn key(layout: &Layout, create: bool) -> Result<Identity> {
    let path = layout.state.join("device-seed-v1");
    if create && !path.try_exists()? {
        service::directory(&layout.state, true)?;
        let mut seed = [0; 32];
        getrandom::fill(&mut seed).map_err(|_| anyhow::anyhow!("device entropy unavailable"))?;
        profile::write_private(&path, &seed, false)?;
    }
    let seed: [u8; 32] = profile::read_private(&path)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid device seed"))?;
    Ok(Identity::derive(&seed, &hardware()?))
}

pub fn provision(layout: &Layout) -> Result<Identity> {
    key(layout, true)
}
pub fn current() -> Option<Identity> {
    let layout = if service::require_administrator().is_ok() {
        Layout::system()
    } else {
        Layout::user()
    }
    .ok()?;
    key(&layout, false).ok()
}
pub fn sign(
    builder: reqwest::RequestBuilder,
    identity: &Identity,
) -> Result<reqwest::RequestBuilder> {
    let req = builder
        .try_clone()
        .context("device proof requires a buffered request")?
        .build()?;
    let context;
    let body = match req.body() {
        None if req.method() == reqwest::Method::GET => {
            context = porthub_mesh::device_proof::get_context(|name| {
                req.headers().get(name).map(|v| v.as_bytes())
            });
            context.as_slice()
        }
        Some(b) => b.as_bytes().context("non-buffered request")?,
        None => &[],
    };
    let target = &req.url()[url::Position::BeforePath..url::Position::AfterQuery];
    let target = porthub_mesh::device_proof::scoped_target(
        target,
        req.headers()
            .get(porthub_mesh::device_proof::SESSION)
            .and_then(|v| v.to_str().ok()),
    );
    let proof = identity
        .sign(
            req.method().as_str(),
            &target,
            body,
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
        )
        .context("device signing failed")?;
    Ok(builder.header(HEADER, proof))
}

// A reboot changes the session, but agent upgrades, retries and service restarts
// on this boot all recover the same session. Never persist it in a VM image.
#[cfg(target_os = "linux")]
fn boot_id() -> Result<String> {
    Ok(fs::read_to_string("/proc/sys/kernel/random/boot_id")?)
}

#[cfg(target_os = "macos")]
fn boot_id() -> Result<String> {
    let output = std::process::Command::new("/usr/sbin/sysctl")
        .args(["-n", "kern.bootsessionuuid"])
        .output()?;
    anyhow::ensure!(output.status.success(), "boot session unavailable");
    Ok(String::from_utf8(output.stdout)?)
}

#[cfg(windows)]
fn boot_id() -> Result<String> {
    let key = windows_registry::CURRENT_USER
        .options()
        .read()
        .write()
        .create()
        .volatile()
        .open(r"Software\PortHub\BootSession")?;
    if let Ok(value) = key.get_string("Id") {
        return Ok(value);
    }
    let id = random_id()?;
    key.set_string("Id", &id)?;
    Ok(id)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn boot_id() -> Result<String> {
    random_id()
}

fn random_id() -> Result<String> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| anyhow::anyhow!("session entropy unavailable"))?;
    Ok(uuid::Uuid::from_bytes(bytes).to_string())
}

pub fn session() -> Result<&'static str> {
    use sha2::{Digest, Sha256};
    static ID: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    if let Some(id) = ID.get() {
        return Ok(id);
    }
    let boot = boot_id()
        .ok()
        .filter(|v| uuid::Uuid::parse_str(v.trim()).is_ok());
    let boot = match boot {
        Some(v) => v,
        None => random_id()?,
    };
    Ok(ID.get_or_init(|| {
        format!(
            "{:x}",
            Sha256::digest(format!("porthub-session-v1\n{}", boot.trim()))
        )
    }))
}
