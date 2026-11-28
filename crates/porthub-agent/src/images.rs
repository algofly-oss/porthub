//! Explicit clipboard uploads through the existing credential-free local broker.
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

const MAX_BYTES: usize = 50_000_000;

#[derive(clap::Args)]
pub struct Args {
    /// Use a per-user agent installation.
    #[arg(long, global = true)]
    pub user: bool,
    /// Override the saved image tenant for this upload; accepts a unique ID prefix.
    #[arg(long)]
    pub registration: Option<String>,
    /// Override copy/paste delivery for this upload.
    #[arg(long, value_enum)]
    pub mode: Option<crate::image_delivery::Mode>,
    #[command(subcommand)]
    pub command: Option<ImageCommand>,
}

#[derive(clap::Subcommand)]
pub enum ImageCommand {
    /// Show or save URL delivery: copy (default) or paste into the focused input.
    Mode { #[arg(value_enum)] mode: Option<crate::image_delivery::Mode> },
    /// Enable, disable or inspect the opt-in Ctrl+Shift+U desktop shortcut.
    Shortcut {
        #[command(subcommand)]
        action: crate::image_shortcut::Action,
    },
    /// Show or save your image-upload tenant. Algofly is preferred by default.
    Tenant {
        #[command(subcommand)]
        command: Option<TenantCommand>,
    },
}
#[derive(clap::Subcommand)]
pub enum TenantCommand {
    /// Show available tenants and the current selection.
    List,
    /// Prefer this tenant; accepts a unique registration or machine ID prefix.
    Set { registration: String },
    /// Clear the preference and return to automatic Algofly selection.
    Reset,
}
#[derive(Clone, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Preference {
    registration: String,
    user: bool,
}
#[derive(Clone)]
struct Tenant {
    id: String,
    machine_id: String,
    gateway: String,
    user: bool,
    enabled: bool,
}
fn tenant_config() -> Result<std::path::PathBuf> {
    Ok(directories::ProjectDirs::from("dev", "porthub", "porthub")
        .context("Cannot locate user configuration")?
        .config_dir()
        .join("images")
        .join("tenant.json"))
}
fn preference() -> Result<Option<Preference>> {
    let path = tenant_config()?;
    if !path.try_exists()? {
        return Ok(None);
    }
    let saved: Preference = serde_json::from_slice(&crate::profile::read_private(&path)?)
        .context("Invalid image tenant preference; run porthub image tenant reset")?;
    ensure!(
        saved.registration.len() == 64 && saved.registration.bytes().all(|b| b.is_ascii_hexdigit()),
        "Invalid saved image tenant"
    );
    Ok(Some(saved))
}
fn registration_scopes(user_only: bool) -> Result<&'static [bool]> {
    #[cfg(windows)]
    {
        ensure!(!user_only,"Per-user Windows services are not supported; use the system registration without --user");
        Ok(&[false])
    }
    #[cfg(not(windows))]
    {
        Ok(if user_only { &[true] } else { &[false, true] })
    }
}
fn tenants(user_only: bool) -> Result<Vec<Tenant>> {
    let mut rows = Vec::new();
    for &user in registration_scopes(user_only)? {
        let layout = if user {
            crate::service::Layout::user()?
        } else {
            crate::service::Layout::system()?
        };
        for record in crate::service::readable::list(&layout)? {
            if !record.private {
                rows.push(Tenant {
                    id: record.id,
                    machine_id: record.machine_id,
                    gateway: record.gateway,
                    user,
                    enabled: record.enabled,
                });
            }
        }
    }
    Ok(rows)
}
fn choose<'a>(
    rows: &'a [Tenant],
    selector: Option<&str>,
    preferred: Option<&Preference>,
) -> Result<&'a Tenant> {
    let selected: Vec<_> = if let Some(selector) = selector {
        let selector = selector.to_ascii_lowercase();
        ensure!(
            (6..=64).contains(&selector.len()) && selector.bytes().all(|b| b.is_ascii_hexdigit())
                || selector.len() == 32
                    && selector.starts_with("porthub-")
                    && selector[8..].bytes().all(|b| b.is_ascii_hexdigit()),
            "Use a registration ID or unique prefix of at least 6 characters from porthub ls"
        );
        rows.iter()
            .filter(|r| {
                r.id.starts_with(&selector)
                    || r.machine_id.starts_with(&selector)
                    || format!("porthub-{}", &r.id[..24]) == selector
            })
            .collect()
    } else if let Some(preferred) = preferred {
        let matching: Vec<_> = rows
            .iter()
            .filter(|r| r.id == preferred.registration && r.user == preferred.user)
            .collect();
        ensure!(matching.len()==1,"Preferred image tenant is unavailable. Use porthub image tenant set <ID> or porthub image tenant reset; no other tenant was selected.");
        matching
    } else {
        let algofly: Vec<_> = rows
            .iter()
            .filter(|r| {
                url::Url::parse(&r.gateway)
                    .ok()
                    .and_then(|u| u.host_str().map(str::to_owned))
                    .as_deref()
                    == Some("porthub.algofly.in")
            })
            .collect();
        if algofly.is_empty() {
            rows.iter().collect()
        } else {
            algofly
        }
    };
    ensure!(selected.len()==1,"Select an image tenant with porthub image tenant set <unique-ID-prefix>; use porthub image tenant list to see available tenants");
    Ok(selected[0])
}
fn tenant_command(user_only: bool, command: Option<TenantCommand>) -> Result<()> {
    match command {
        Some(TenantCommand::Reset) => {
            let path = tenant_config()?;
            if path.try_exists()? {
                crate::profile::read_private(&path)?;
                std::fs::remove_file(path)?;
            }
            println!("Image tenant preference cleared. Algofly is preferred automatically.");
        }
        Some(TenantCommand::Set { registration }) => {
            let rows = tenants(user_only)?;
            let selected = choose(&rows, Some(&registration), None)?;
            let path = tenant_config()?;
            let mut directory = std::fs::DirBuilder::new();
            directory.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                directory.mode(0o700);
            }
            directory.create(path.parent().context("Missing configuration directory")?)?;
            crate::profile::write_private(
                &path,
                &serde_json::to_vec_pretty(&Preference {
                    registration: selected.id.clone(),
                    user: selected.user,
                })?,
                true,
            )?;
            println!(
                "Preferred image tenant: {} ({})",
                selected.gateway,
                &selected.id[..12]
            );
        }
        None | Some(TenantCommand::List) => {
            let rows = tenants(user_only)?;
            let saved = if user_only { None } else { preference()? };
            let selected = choose(&rows, None, saved.as_ref()).ok();
            for row in &rows {
                println!(
                    "{} {}  {}{}{}",
                    if selected.is_some_and(|s| s.id == row.id && s.user == row.user) {
                        "*"
                    } else {
                        " "
                    },
                    &row.id[..12],
                    row.gateway,
                    if row.user { " (user)" } else { "" },
                    if row.enabled { "" } else { " (disabled)" }
                );
            }
            println!(
                "{}",
                if saved.is_some() {
                    "Saved preference; * marks the selected tenant."
                } else {
                    "Automatic preference: Algofly, or the sole installed tenant. * marks the selection."
                }
            );
            if selected.is_none() {
                println!("Select one with: porthub image tenant set <unique-ID-prefix>");
            }
        }
    }
    Ok(())
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LastUpload {
    registration: String,
    user: bool,
    url: String,
}
fn last_upload_path() -> Result<std::path::PathBuf> {
    Ok(tenant_config()?.with_file_name("last-upload.json"))
}
fn remember_upload(registration: &str, user: bool, url: &str) -> Result<()> {
    let path = last_upload_path()?;
    let mut directory = std::fs::DirBuilder::new();
    directory.recursive(true);
    #[cfg(unix)] {
        use std::os::unix::fs::DirBuilderExt;
        directory.mode(0o700);
    }
    directory.create(path.parent().context("Missing image configuration directory")?)?;
    crate::profile::write_private(&path, &serde_json::to_vec(&LastUpload {
        registration: registration.into(), user, url: url.into(),
    })?, true)
}
fn matching_upload(saved: &LastUpload, registration: &str, user: bool, clipboard: &str) -> bool {
    saved.registration == registration && saved.user == user && saved.url == clipboard
        && url::Url::parse(&saved.url).is_ok_and(|url| matches!(url.scheme(), "http" | "https")
            && url.host_str().is_some() && url.username().is_empty() && url.password().is_none())
}
fn gateway_image_url(gateway: &str, text: &str) -> bool {
    if text.trim() != text { return false; }
    let (Ok(gateway), Ok(url)) = (url::Url::parse(gateway), url::Url::parse(text)) else { return false; };
    if !matches!(url.scheme(), "http" | "https") || url.origin() != gateway.origin()
        || !url.username().is_empty() || url.password().is_some() || url.query().is_some() || url.fragment().is_some() { return false; }
    let short = url.path().strip_prefix("/i/").or_else(||url.path().strip_prefix("/r/"));
    if let Some(code) = short.and_then(|path|path.strip_suffix(".png")) {
        return code.len() == 5 && code.bytes().all(|c|b"23456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz".contains(&c));
    }
    url.path().strip_prefix("/api/images/public/").is_some_and(|id|id.len()==32 && id.bytes().all(|c|c.is_ascii_digit() || (b'a'..=b'f').contains(&c)))
}
fn clipboard_upload_url(registration: &Tenant) -> Result<Option<String>> {
    let mut clipboard = arboard::Clipboard::new()?;
    // A newly copied image always takes precedence over any text representation.
    if clipboard.get_image().is_ok() { return Ok(None); }
    let Ok(text) = clipboard.get_text() else { return Ok(None); };
    // Also recognize links copied by older agents that had no last-upload record.
    if gateway_image_url(&registration.gateway, &text) { return Ok(Some(text)); }
    let path = last_upload_path()?;
    if !path.try_exists()? { return Ok(None); }
    let bytes = crate::profile::read_private(&path)?;
    ensure!(bytes.len() <= 8192, "Invalid last image upload record");
    let saved: LastUpload = serde_json::from_slice(&bytes)?;
    Ok(matching_upload(&saved, &registration.id, registration.user, &text).then_some(text))
}

fn clipboard_pixels() -> Result<image::RgbaImage> {
    let mut clipboard = arboard::Clipboard::new().context(
        "Cannot access the desktop clipboard. Run this command in your graphical session.",
    )?;
    let data = clipboard
        .get_image()
        .context("No image on the clipboard. Take a screenshot or copy an image first.")?;
    let pixels = data
        .width
        .checked_mul(data.height)
        .context("Invalid clipboard image")?;
    ensure!(
        pixels > 0 && pixels <= 32 * 1024 * 1024,
        "Clipboard image exceeds 32 megapixels or is empty"
    );
    ensure!(data.bytes.len() == pixels * 4, "Invalid clipboard image");
    image::RgbaImage::from_raw(
        data.width.try_into()?,
        data.height.try_into()?,
        data.bytes.into_owned(),
    )
    .context("Invalid clipboard image")
}

struct UploadImage {
    encoded: Vec<u8>,
    #[cfg(target_os = "macos")]
    generation: Option<isize>,
    // Retain common screenshot sizes for a direct byte comparison. Large captures
    // can use their lossless wire payload to verify a subsequent clipboard read.
    pixels: Option<image::RgbaImage>,
}

impl UploadImage {
    fn from_pixels(image: image::RgbaImage) -> Result<Self> {
        use image::{ExtendedColorType::Rgba8, ImageEncoder};
        let (width, height) = image.dimensions();
        let mut encoded = Vec::new();
        let webp = image::codecs::webp::WebPEncoder::new_lossless(&mut encoded).write_image(
            image.as_raw(),
            width,
            height,
            Rgba8,
        );
        if webp.is_err() || encoded.len() > MAX_BYTES {
            // PNG also handles dimensions beyond the WebP format's maximum.
            encoded.clear();
            image::codecs::png::PngEncoder::new(&mut encoded).write_image(
                image.as_raw(),
                width,
                height,
                Rgba8,
            )?;
        }
        ensure!(encoded.len() <= MAX_BYTES, "Clipboard image exceeds 50 MB");
        let pixels = (image.as_raw().len() <= 16 * 1024 * 1024).then_some(image);
        Ok(Self { encoded, pixels, #[cfg(target_os = "macos")] generation: None })
    }

    fn capture() -> Result<Self> {
        #[cfg(target_os = "macos")]
        {
            let board = objc2_app_kit::NSPasteboard::generalPasteboard();
            Self::from_mac_board(&board, clipboard_pixels)
        }
        #[cfg(not(target_os = "macos"))]
        Self::from_pixels(clipboard_pixels()?)
    }

    #[cfg(target_os = "macos")]
    fn from_mac_board(board: &objc2_app_kit::NSPasteboard, pixels: impl FnOnce() -> Result<image::RgbaImage>) -> Result<Self> {
        let generation = board.changeCount();
        // PNG-only screenshot producers need no TIFF conversion. Keep the
        // portal's usual decode/normalize path authoritative over public bytes.
        let png = board.dataForType(unsafe { objc2_app_kit::NSPasteboardTypePNG })
            .filter(|data| data.len() > 0 && data.len() <= MAX_BYTES)
            .map(|data| data.to_vec())
            .filter(|data| image::guess_format(data).ok() == Some(image::ImageFormat::Png));
        if let Some(png) = &png {
            let (width, height) = image::ImageReader::with_format(std::io::Cursor::new(png), image::ImageFormat::Png).into_dimensions()?;
            ensure!((1..=32 * 1024 * 1024).contains(&(u64::from(width) * u64::from(height))),
                "Clipboard image exceeds 32 megapixels or is empty");
        }
        let encoded = match png {
            Some(png) if png.len() <= 1024 * 1024 => png,
            Some(png) => {
                // A large PNG may compress much better; retain whichever wire
                // representation is smaller. PNG-only pasteboards can still upload.
                let rgba = image::load_from_memory_with_format(&png, image::ImageFormat::Png)?.into_rgba8();
                match Self::from_pixels(rgba) {
                    Ok(alternative) if alternative.encoded.len() < png.len() => alternative.encoded,
                    _ => png,
                }
            }
            None => Self::from_pixels(pixels()?)?.encoded,
        };
        ensure!(board.changeCount() == generation, "Clipboard changed while reading the image");
        Ok(Self { encoded, pixels: None, generation: Some(generation) })
    }

    fn unchanged(&self) -> bool {
        #[cfg(target_os = "macos")]
        if let Some(generation) = self.generation {
            return objc2_app_kit::NSPasteboard::generalPasteboard().changeCount() == generation;
        }
        clipboard_pixels().is_ok_and(|current| self.matches(&current))
    }

    fn matches(&self, current: &image::RgbaImage) -> bool {
        match &self.pixels {
            Some(original) => original == current,
            None => image::load_from_memory(&self.encoded)
                .is_ok_and(|original| original.into_rgba8() == *current),
        }
    }
}

pub async fn run(mut args: Args) -> Result<()> {
    if let Some(command) = args.command.take() {
        ensure!(
            args.registration.is_none() && args.mode.is_none(),
            "Upload overrides cannot be combined with image configuration commands"
        );
        return match command {
            ImageCommand::Mode { mode } => crate::image_delivery::configure(mode),
            ImageCommand::Tenant { command } => tenant_command(args.user, command),
            ImageCommand::Shortcut { action } => crate::image_shortcut::run(action, args.user),
        };
    }
    upload_clipboard(args).await
}
async fn upload_clipboard(args: Args) -> Result<()> {
    // Desktop integrations invoke this command once per shortcut. Lock before
    // reading so repeated key presses cannot upload the same image concurrently.
    use fs2::FileExt;
    let dirs = directories::ProjectDirs::from("dev", "porthub", "porthub")
        .context("Cannot locate user state directory")?;
    std::fs::create_dir_all(dirs.cache_dir())?;
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(dirs.cache_dir().join("clipboard-upload.lock"))?;
    if let Err(error) = lock.try_lock_exclusive() {
        if error.kind() == std::io::ErrorKind::WouldBlock || error.raw_os_error() == fs2::lock_contended_error().raw_os_error() {
            // Ignore keyboard auto-repeat while the first invocation owns delivery.
            return Ok(());
        }
        return Err(error.into());
    }
    let mode = match args.mode { Some(mode) => mode, None => crate::image_delivery::preference()? };
    let focus = if mode == crate::image_delivery::Mode::Paste { Some(crate::image_delivery::Focus::capture()?) } else { None };
    let rows = tenants(args.user)?;
    let preferred = if args.registration.is_some() || args.user {
        None
    } else {
        preference()?
    };
    let registration = choose(&rows, args.registration.as_deref(), preferred.as_ref())?;
    let layout = if registration.user {
        crate::service::Layout::user()?
    } else {
        crate::service::Layout::system()?
    };
    let mut original = match tokio::task::spawn_blocking(UploadImage::capture).await? {
        Ok(original) => original,
        Err(error) => {
            if let Some(url) = clipboard_upload_url(registration)? {
                println!("{url}");
                if let Some(focus) = focus {
                    tokio::task::spawn_blocking(move || {
                        ensure!(arboard::Clipboard::new()?.get_text().is_ok_and(|current| current == url), "Clipboard changed before paste; its contents were preserved");
                        focus.paste(&url)
                    }).await??;
                }
                return Ok(());
            }
            return Err(error);
        }
    };
    let mut stream = crate::exposure_broker::connect_stream(&layout, &registration.id).await?;
    let request = json!({"operation":"image_upload","size":original.encoded.len(),"request_id":uuid::Uuid::new_v4().simple().to_string()});
    let mut header = serde_json::to_vec(&request)?;
    header.push(b'\n');
    let reply = tokio::time::timeout(Duration::from_secs(330), async {
        stream.write_all(&header).await?;
        stream.write_all(&original.encoded).await?;
        #[cfg(target_os = "macos")]
        let release_encoded = original.generation.is_some() || original.pixels.is_some();
        #[cfg(not(target_os = "macos"))]
        let release_encoded = original.pixels.is_some();
        if release_encoded {
            // A raw comparison is available, release the wire payload during the upload.
            original.encoded = Vec::new();
        }
        let mut reader = BufReader::new(stream);
        let bytes = crate::exposure_protocol::line(&mut reader).await?;
        Ok::<Value, anyhow::Error>(serde_json::from_slice(&bytes)?)
    })
    .await
    .context("Image upload timed out; clipboard preserved")??;
    if let Some(error) = reply["error"].as_str() {
        anyhow::bail!("{error}");
    }
    let url = reply["url"]
        .as_str()
        .context("Agent returned no image URL; update the agent")?;
    let parsed =
        url::Url::parse(&format!("{}/", registration.gateway.trim_end_matches('/')))?.join(url)?;
    ensure!(
        matches!(parsed.scheme(), "https" | "http")
            && parsed.host_str().is_some()
            && parsed.username().is_empty()
            && parsed.password().is_none(),
        "Invalid image URL"
    );
    // Always print the link, including when clipboard access subsequently fails.
    println!("{parsed}");
    let url = parsed.to_string();
    let registration_id = registration.id.clone();
    let registration_user = registration.user;
    tokio::task::spawn_blocking(move || {
        ensure!(original.unchanged(),"Image uploaded. Clipboard changed during upload, so it was preserved. Copy the URL from Hosted images.");
        copy_url(&url)?;
        if let Err(error) = remember_upload(&registration_id, registration_user, &url) {
            eprintln!("Image link copied, but its repeat-paste record could not be saved: {error}");
        }
        if let Some(focus) = focus {
            ensure!(arboard::Clipboard::new()?.get_text().is_ok_and(|current| current == url), "Clipboard changed before paste; paste the image URL manually.");
            focus.paste(&url).context("Image link copied, but direct paste could not complete")?;
        }
        Ok::<_, anyhow::Error>(())
    }).await??;
    Ok(())
}

fn copy_url(url: &str) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        // These utilities fork to retain clipboard ownership after this command
        // exits. Dropping a short-lived arboard clipboard would lose the URL.
        use std::{
            io::Write,
            process::{Command, Stdio},
        };
        let wayland = std::env::var_os("WAYLAND_DISPLAY").is_some();
        let (program, args): (&str, &[&str]) = if wayland {
            ("wl-copy", &["--type", "text/plain;charset=utf-8"])
        } else {
            (
                "xclip",
                &["-selection", "clipboard", "-in", "-target", "UTF8_STRING"],
            )
        };
        let mut child = Command::new(program).args(args).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().with_context(||format!("Image uploaded. Install {} to copy links, then use Copy link in Hosted images.",if wayland {"wl-clipboard"}else{"xclip"}))?;
        child
            .stdin
            .take()
            .context("Cannot write clipboard")?
            .write_all(url.as_bytes())?;
        ensure!(
            child.wait()?.success(),
            "Image uploaded, but clipboard write failed. Use Copy link in Hosted images."
        );
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        arboard::Clipboard::new()?.set_text(url)?;
        Ok(())
    }
}
const IMAGE_PART_BYTES: usize = 1024 * 1024;

fn use_parallel_upload(size: usize, is_webp: bool) -> bool {
    // Start the second binary request only when a lossless WebP spans two
    // parts. One-part WebPs avoid the extra round trip to finish multipart.
    if is_webp { size > IMAGE_PART_BYTES } else { size >= 2 * IMAGE_PART_BYTES }
}

async fn upload_image(control: &crate::control::Control, request_id: &str, bytes: Vec<u8>)
    -> Result<crate::control::Reply, crate::control::Failure> {
    use crate::control::Failure;
    use futures_util::{stream, StreamExt, TryStreamExt};
    use sha2::{Digest, Sha256};
    let bytes = bytes::Bytes::from(bytes);
    let size = bytes.len();
    if use_parallel_upload(size, image::guess_format(&bytes).ok() == Some(image::ImageFormat::WebP)) {
        let digest = format!("{:x}", Sha256::digest(&bytes));
        let prefix = format!("machines/client/images/{request_id}");
        let base = control.authorities().into_iter().next().ok_or(Failure::Unavailable)?;
        let parts = stream::iter(0..size.div_ceil(IMAGE_PART_BYTES)).map(|index| {
            let data = bytes.slice(index * IMAGE_PART_BYTES..size.min((index + 1) * IMAGE_PART_BYTES));
            let path = format!("{prefix}/parts/{index}");
            let digest = &digest;
            let base = &base;
            async move {
                control.image_request(reqwest::Method::PUT, &path, data, size, digest, base).await.map(|_| ())
            }
        }).buffer_unordered(4).try_collect::<Vec<_>>().await;
        match parts {
            Ok(_) => match control.image_request(reqwest::Method::POST, &format!("{prefix}/complete"), bytes::Bytes::new(), size, &digest, &base).await {
                Ok(reply) => return Ok(reply),
                Err(Failure::Rejected(409)) | Err(Failure::Unavailable) => {}, // Origin restart or split ingress.
                Err(error) => return Err(error),
            },
            Err(Failure::Rejected(404 | 405)) | Err(Failure::Unavailable) => {}, // Old or unavailable origin.
            Err(error) => return Err(error),
        }
    }
    control.request(reqwest::Method::POST, "machines/client/images", Some(json!({
        "machine_id":control.profile().machine_id,"token":control.profile().token,
        "image":STANDARD.encode(bytes),"request_id":request_id,"name":"Clipboard image"
    })), &[]).await
}

pub(crate) async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    mut reader: BufReader<S>,
    control: &crate::control::Control,
    message: Value,
) -> Result<()> {
    let size = message["size"].as_u64().context("Missing image size")?;
    ensure!(size > 0 && size <= MAX_BYTES as u64, "Invalid image size");
    let request_id = message["request_id"]
        .as_str()
        .context("Missing upload identity")?;
    ensure!(
        request_id.len() == 32 && request_id.bytes().all(|b| b.is_ascii_hexdigit()),
        "Invalid upload identity"
    );
    let mut bytes = vec![0; size as usize];
    tokio::time::timeout(Duration::from_secs(15), reader.read_exact(&mut bytes)).await??;
    let result = upload_image(control, request_id, bytes).await;
    let reply = match result {
        Ok(reply) => reply
            .json()
            .unwrap_or_else(|_| json!({"error":"Invalid upload response"})),
        Err(error) => {
            json!({"error":format!("{error}. Check the portal's image storage and try again.")})
        }
    };
    let mut bytes = serde_json::to_vec(&reply)?;
    bytes.push(b'\n');
    reader.get_mut().write_all(&bytes).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "macos")]
    #[test]
    fn named_mac_pasteboard_keeps_native_png_and_detects_replacement() {
        use objc2_app_kit::{NSPasteboard, NSPasteboardTypePNG};
        use objc2_foundation::NSData;
        let board = NSPasteboard::pasteboardWithUniqueName();
        let pixels = image::RgbaImage::from_pixel(5, 4, image::Rgba([40, 12, 190, 128]));
        let mut png = std::io::Cursor::new(Vec::new());
        pixels.write_to(&mut png, image::ImageFormat::Png).unwrap();
        board.clearContents();
        assert!(board.setData_forType(Some(&NSData::with_bytes(png.get_ref())), unsafe { NSPasteboardTypePNG }));
        let upload = UploadImage::from_mac_board(&board, || panic!("small PNG must skip TIFF decode")).unwrap();
        assert_eq!(upload.encoded, *png.get_ref());
        assert_eq!(upload.generation, Some(board.changeCount()));
        board.clearContents();
        assert_ne!(upload.generation, Some(board.changeCount()));
        let raced = UploadImage::from_mac_board(&board, || {
            board.clearContents();
            Ok(pixels)
        });
        assert!(raced.is_err());
        // A valid RGBA8 IHDR declares 8192×8192 pixels even though the
        // encoded buffer is tiny. Reject before decoding or sending anything.
        let mut oversized = png.into_inner();
        oversized[16..20].copy_from_slice(&8192_u32.to_be_bytes());
        oversized[20..24].copy_from_slice(&8192_u32.to_be_bytes());
        oversized[29..33].copy_from_slice(&0x72aaca59_u32.to_be_bytes());
        assert!(board.setData_forType(Some(&NSData::with_bytes(&oversized)), unsafe { NSPasteboardTypePNG }));
        let result = UploadImage::from_mac_board(&board, || panic!("oversized PNG fell back to TIFF"));
        assert!(result.err().unwrap().to_string().contains("32 megapixels"));
        // AppKit owns the named pasteboard until explicitly released.
        unsafe { let _: () = objc2::msg_send![&*board, releaseGlobally]; }
    }

    #[test]
    fn multipart_threshold_keeps_small_uploads_on_one_request() {
        assert!(!use_parallel_upload(IMAGE_PART_BYTES - 1, true));
        assert!(!use_parallel_upload(IMAGE_PART_BYTES, true));
        assert!(use_parallel_upload(IMAGE_PART_BYTES + 1, true));
        assert!(!use_parallel_upload(IMAGE_PART_BYTES + 1, false));
        assert!(!use_parallel_upload(2 * IMAGE_PART_BYTES - 1, false));
        assert!(use_parallel_upload(2 * IMAGE_PART_BYTES, false));
    }

    #[test]
    fn clipboard_wire_image_preserves_all_rgba_bytes_and_dimensions() {
        let image = image::RgbaImage::from_fn(29, 7, |x, y| {
            image::Rgba([x as u8, y as u8, (x+y) as u8, [0, 19, 255][x as usize % 3]])
        });
        let mut upload = UploadImage::from_pixels(image.clone()).unwrap();
        assert_eq!(image::guess_format(&upload.encoded).unwrap(), image::ImageFormat::WebP);
        let decoded = image::load_from_memory(&upload.encoded).unwrap().into_rgba8();
        assert_eq!(decoded.as_raw(), image.as_raw());
        let mut changed = image.clone();
        changed.get_pixel_mut(0,0).0[0] ^= 1; // Hidden RGB is still part of a transparent pixel.
        let reshaped = image::RgbaImage::from_raw(7,29,image.as_raw().clone()).unwrap();
        for _ in 0..2 {
            assert!(upload.matches(&image));
            assert!(!upload.matches(&changed));
            assert!(!upload.matches(&reshaped));
            upload.pixels = None;
        }
    }

    #[test]
    fn clipboard_wire_image_falls_back_to_png_beyond_webp_dimensions() {
        let original = image::RgbaImage::new(16_385, 1);
        let upload = UploadImage::from_pixels(original.clone()).unwrap();
        assert_eq!(image::guess_format(&upload.encoded).unwrap(), image::ImageFormat::Png);
        assert_eq!(image::load_from_memory(&upload.encoded).unwrap().into_rgba8(), original);
    }

    #[test]
    fn existing_gateway_image_links_are_reused_without_an_upload_record() {
        assert!(gateway_image_url("https://porthub.example", "https://porthub.example/i/AbC23.png"));
        assert!(gateway_image_url("https://porthub.example", "https://porthub.example/r/Def45.png"));
        assert!(!gateway_image_url("https://porthub.example", "https://other.example/i/AbC23.png"));
        assert!(!gateway_image_url("https://porthub.example", "https://porthub.example/some-page"));
        assert!(!gateway_image_url("https://porthub.example", "unrelated clipboard text"));
    }
    #[test]
    fn repeat_pastes_only_the_exact_last_url_for_the_selected_tenant() {
        let saved = LastUpload { registration: "a".repeat(64), user: false, url: "https://example.invalid/i/AbC23.png".into() };
        assert!(matching_upload(&saved, &saved.registration, false, &saved.url));
        assert!(!matching_upload(&saved, &"b".repeat(64), false, &saved.url));
        assert!(!matching_upload(&saved, &saved.registration, true, &saved.url));
        assert!(!matching_upload(&saved, &saved.registration, false, "some unrelated clipboard text"));
        assert!(!matching_upload(&saved, &saved.registration, false, "https://example.invalid/i/Other.png"));
    }
    fn tenant(id: char, gateway: &str, user: bool) -> Tenant {
        Tenant {
            id: id.to_string().repeat(64),
            machine_id: id.to_string().repeat(24),
            gateway: gateway.into(),
            user,
            enabled: true,
        }
    }
    #[test]
    fn image_tenants_only_inspect_supported_service_scopes() {
        #[cfg(windows)]
        {
            assert_eq!(registration_scopes(false).unwrap(), &[false]);
            assert!(registration_scopes(true).is_err());
        }
        #[cfg(not(windows))]
        {
            assert_eq!(registration_scopes(false).unwrap(), &[false, true]);
            assert_eq!(registration_scopes(true).unwrap(), &[true]);
        }
    }
    #[test]
    fn preference_is_explicit_and_algofly_is_the_automatic_default() -> Result<()> {
        let mut rows = vec![
            tenant('a', "http://luna.local", false),
            tenant('b', "https://porthub.algofly.in", false),
        ];
        ensure!(choose(&rows, None, None)?.id == rows[1].id);
        let saved = Preference {
            registration: rows[0].id.clone(),
            user: false,
        };
        ensure!(choose(&rows, None, Some(&saved))?.id == rows[0].id);
        ensure!(choose(&rows, Some("bbbbbb"), Some(&saved))?.id == rows[1].id);
        ensure!(choose(&rows, Some("bb"), None).is_err());
        rows[1].enabled = false;
        ensure!(
            choose(&rows, None, None)?.id == rows[1].id,
            "Never fall back from a disabled Algofly tenant"
        );
        let stale = Preference {
            registration: "c".repeat(64),
            user: false,
        };
        ensure!(choose(&rows, None, Some(&stale)).is_err());
        rows.push(tenant('b', "https://porthub.algofly.in", true));
        ensure!(choose(&rows, Some("bbbbbb"), None).is_err());
        ensure!(choose(&rows, None, None).is_err());
        Ok(())
    }
    #[tokio::test]
    async fn broker_forwards_bounded_image_and_returns_public_url_without_credentials() -> Result<()>
    {
        use axum::{routing::post, Json, Router};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let router = Router::new().route(
            "/api/machines/client/images",
            post(|Json(body): Json<Value>| async move {
                assert_eq!(body["machine_id"], "0123456789abcdef01234567");
                assert_eq!(body["token"], "private-test-token");
                assert_eq!(body["request_id"], "a".repeat(32));
                assert_eq!(
                    STANDARD.decode(body["image"].as_str().unwrap()).unwrap(),
                    b"test-image-bytes"
                );
                Json(json!({"url":"https://images.example.invalid/api/images/public/abc"}))
            }),
        );
        let server = tokio::spawn(async move { axum::serve(listener, router).await });
        let profile: crate::profile::Profile = serde_json::from_value(
            json!({"server":format!("http://{address}"),"machine_id":"0123456789abcdef01234567","token":"private-test-token","allow_insecure_http_for_tests":true}),
        )?;
        let control = crate::control::Control::new(profile)?;
        let (mut client, stream) = tokio::io::duplex(65536);
        let message = json!({"size":16,"request_id":"a".repeat(32)});
        let upload = serve(BufReader::new(stream), &control, message);
        let client = async {
            client.write_all(b"test-image-bytes").await?;
            let bytes = crate::exposure_protocol::line(&mut BufReader::new(client)).await?;
            let reply: Value = serde_json::from_slice(&bytes)?;
            ensure!(reply["url"] == "https://images.example.invalid/api/images/public/abc");
            ensure!(!String::from_utf8_lossy(&bytes).contains("private-test-token"));
            Ok::<_, anyhow::Error>(())
        };
        let result = tokio::try_join!(upload, client);
        server.abort();
        result?;
        let (_, stream) = tokio::io::duplex(64);
        assert!(serve(
            BufReader::new(stream),
            &control,
            json!({"size":MAX_BYTES+1,"request_id":"a".repeat(32)})
        )
        .await
        .is_err());
        Ok(())
    }
}
