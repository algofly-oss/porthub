//! The native fallback and the browser worker share the same immutable assets.
use super::*;
use axum::{body::Body, http::header, response::Response};
use flate2::read::GzDecoder;
use std::io::Read;
use tokio_util::io::ReaderStream;

pub(super) const ID: &str = "tinyasr-en";
const ENGLISH: &str = "en-ru-uk.tzf.gz";
const VAD: &str = "silero_vad.onnx.gz";
const RUNTIME: &str = "tinyasr.wasm";

fn bundle() -> PathBuf {
    std::env::var_os("PORTHUB_TINYASR_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/app/tinyasr"))
}

pub(super) fn installed() -> bool {
    [ENGLISH, VAD]
        .iter()
        .all(|file| bundle().join(file).is_file())
}

pub(super) async fn asset(
    State(app): State<Arc<App>>,
    Path(name): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    auth::current_user(&app, &headers).await?;
    let manager = manager(&app).await?;
    {
        let settings = lock(&manager.settings);
        if !settings.enabled || settings.model != ID {
            return Err(ApiError::new(StatusCode::CONFLICT, "TinyASR is inactive"));
        }
    }
    let (file, mime) = match name.as_str() {
        "english" => (ENGLISH, "application/octet-stream"),
        "vad" => (VAD, "application/octet-stream"),
        "wasm" => (RUNTIME, "application/wasm"),
        _ => {
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                "Unknown dictation asset",
            ))
        }
    };
    let input = tokio::fs::File::open(bundle().join(file))
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "Dictation assets unavailable",
            )
        })?;
    let mut response = Response::builder()
        .header(header::CONTENT_TYPE, mime)
        .header(
            header::CACHE_CONTROL,
            "private, max-age=31536000, immutable",
        )
        .header("X-Content-Type-Options", "nosniff");
    if file != RUNTIME {
        response = response.header(header::CONTENT_ENCODING, "gzip");
    }
    Ok(response
        .body(Body::from_stream(ReaderStream::new(input)))
        .unwrap())
}

fn unpack(name: &str, size: usize) -> Result<Vec<u8>, String> {
    let file = std::fs::File::open(bundle().join(name)).map_err(|_| "TinyASR assets missing")?;
    let mut bytes = Vec::with_capacity(size);
    GzDecoder::new(file)
        .take(size as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "Could not unpack dictation assets")?;
    if bytes.len() != size {
        return Err("Incorrect TinyASR asset size".into());
    }
    Ok(bytes)
}

pub(super) fn load() -> Result<::tinyasr::Models, String> {
    let mut models = ::tinyasr::Models::load(::tinyasr::Files {
        asr: &unpack(ENGLISH, 38_257_705)?,
        vad: &unpack(VAD, 2_204_103)?,
    })?;
    models.set_threads(std::thread::available_parallelism().map_or(1, |n| n.get().min(4)));
    Ok(models)
}

pub(super) fn recognize(
    models: &::tinyasr::Models,
    audio: &[f32],
    cancel: &CancelToken,
) -> Result<String, String> {
    let mut file = ::tinyasr::Transcription::new(models, "en", 1)?;
    file.push(audio);
    file.finish();
    let mut text = String::new();
    for words in file {
        if cancel.is_cancelled() {
            return Err("Transcription cancelled".into());
        }
        for word in words {
            if !text.is_empty() && !word.join {
                text.push(' ');
            }
            text.push_str(&word.text);
        }
    }
    Ok(text.trim().to_owned())
}
