use super::*;
use axum::{
    extract::{Request, State},
    middleware::Next,
    response::Response,
};
use futures_util::{StreamExt, TryStreamExt, stream};
use image::{ExtendedColorType::Rgba8, ImageEncoder};
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};

#[derive(Clone, Copy)]
struct Link {
    rate: f64,
    rtt: f64,
}
async fn shaped(State(link): State<Link>, request: Request, next: Next) -> Response {
    let length = request
        .headers()
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    tokio::time::sleep(Duration::from_secs_f64(
        link.rtt + length as f64 / link.rate,
    ))
    .await;
    next.run(request).await
}
const PART: usize = 1024 * 1024;
async fn upload(
    client: &reqwest::Client,
    url: &str,
    machine: ObjectId,
    bytes: &[u8],
    parts: bool,
) -> Result<(Duration, String)> {
    let id = uuid::Uuid::new_v4().simple().to_string();
    let start = Instant::now();
    let response = if !parts {
        client.post(url).json(&json!({"machine_id":machine.to_hex(),"token":"fixture","image":STANDARD.encode(bytes),"request_id":id})).send().await?
    } else {
        let hash = format!("{:x}", Sha256::digest(bytes));
        let auth = |req: reqwest::RequestBuilder| {
            req.bearer_auth("fixture")
                .header("x-porthub-machine", machine.to_hex())
                .header("x-porthub-image-size", bytes.len())
                .header("x-porthub-image-sha256", &hash)
        };
        stream::iter(bytes.chunks(PART).enumerate())
            .map(|(i, p)| {
                let req = auth(client.put(format!("{url}/{id}/parts/{i}"))).body(p.to_vec());
                async move { req.send().await?.error_for_status().map(|_| ()) }
            })
            .buffer_unordered(4)
            .try_collect::<Vec<_>>()
            .await?;
        auth(client.post(format!("{url}/{id}/complete")))
            .send()
            .await?
    };
    let meta: Value = response.error_for_status()?.json().await?;
    Ok((start.elapsed(), meta["path"].as_str().unwrap().to_owned()))
}
#[tokio::test]
#[ignore = "controlled per-connection HTTP benchmark; requires isolated MongoDB"]
async fn compare_clipboard_threshold_crossover() -> Result<()> {
    let case = Case::new(Config::default()).await?;
    let result = run_crossover(&case).await;
    case.db.drop().await?;
    result
}

async fn run_crossover(case: &Case) -> Result<()> {
    let (owner, _) = case.user("image-threshold@example.invalid", "user").await?;
    let machine = ObjectId::new();
    case.app
        .collection("machines")
        .insert_one(doc! {"_id":machine,"token":"fixture","user_id":owner})
        .await?;
    let image = if let Ok(path) = std::env::var("PORTHUB_IMAGE_BENCH_PNG") {
        image::open(path)?
            .resize_exact(1920, 1080, image::imageops::FilterType::Triangle)
            .into_rgba8()
    } else {
        let mut x = 7u32;
        image::RgbaImage::from_fn(900, 640, |_, _| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            let mut pixel = x.to_le_bytes();
            pixel[3] = 255;
            image::Rgba(pixel)
        })
    };
    let mut png = Vec::new();
    let mut webp = Vec::new();
    image::codecs::png::PngEncoder::new(&mut png).write_image(
        &image,
        image.width(),
        image.height(),
        Rgba8,
    )?;
    image::codecs::webp::WebPEncoder::new_lossless(&mut webp).write_image(
        &image,
        image.width(),
        image.height(),
        Rgba8,
    )?;
    ensure!(
        png.len() >= 2 * PART && (PART + 1..2 * PART).contains(&webp.len()),
        "sample must cross the 2 MiB threshold"
    );
    eprintln!("Crossover sizes: PNG {}, WebP {}", png.len(), webp.len());
    for (rate, rtt) in [(2, 15), (8, 80), (100, 1), (100, 100)] {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let base = format!("http://{}", l.local_addr()?);
        let url = format!("{base}/api/machines/client/images");
        let app = case
            .router
            .clone()
            .layer(axum::middleware::from_fn_with_state(
                Link {
                    rate: (rate * PART) as f64,
                    rtt: rtt as f64 / 1000.,
                },
                shaped,
            ));
        let _server = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
            axum::serve(l, app).await
        }));
        let client = reqwest::Client::builder().http1_only().build()?;
        let mut samples = [Vec::new(), Vec::new(), Vec::new()];
        for round in 0..3 {
            for i in 0..3 {
                let i = (i + round) % 3;
                let (d, path) = upload(
                    &client,
                    &url,
                    machine,
                    if i == 0 { &png } else { &webp },
                    i != 1,
                )
                .await?;
                samples[i].push(d.as_millis());
                if round == 0 {
                    let data = client
                        .get(format!("{base}{path}"))
                        .send()
                        .await?
                        .error_for_status()?
                        .bytes()
                        .await?;
                    ensure!(
                        image::guess_format(&data)? == image::ImageFormat::Png
                            && image::load_from_memory(&data)?.into_rgba8() == image
                    );
                }
            }
        }
        for s in &mut samples {
            s.sort_unstable()
        }
        eprintln!(
            "Crossover {rate} MiB/s, {rtt}ms RTT: median PNG multipart {} ms, WebP single {} ms, WebP multipart {} ms",
            samples[0][1], samples[1][1], samples[2][1]
        );
    }
    Ok(())
}
