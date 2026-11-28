//! Verify the image returned by the public URL after an enrolled client upload.
use super::*;
use anyhow::{ensure, Context, Result};
use image::{ExtendedColorType::Rgba8, ImageEncoder};
use mongodb::bson::oid::ObjectId;
use sha2::{Digest, Sha256};

#[tokio::test]
#[ignore = "requires isolated MongoDB"]
async fn webp_upload_returns_a_lossless_public_png_over_both_upload_paths() -> Result<()> {
    let client = mongodb::Client::with_uri_str(std::env::var("PORTHUB_TEST_MONGO_URI")?).await?;
    let db = client.database(&format!("ph_image_webp_{}", uuid::Uuid::new_v4().simple()));
    let app = Arc::new(App::new(Default::default(), db.clone()));
    let result=async {
        let user=ObjectId::new();let machine=ObjectId::new();let token=uuid::Uuid::new_v4().to_string();
        app.collection("users").insert_one(doc!{"_id":user}).await?;
        app.collection("machines").insert_one(doc!{"_id":machine,"user_id":user,"name":"fixture","token":&token}).await?;
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let base=format!("http://{}",listener.local_addr()?);
        let _server=tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move{axum::serve(listener,router().with_state(app)).await}));
        let http=reqwest::Client::new();
        for (w,h) in [(64,33),(1100,600)]{
            let mut random=9u32;
            let image=image::RgbaImage::from_fn(w,h,|_,_|{
                random^=random<<13;random^=random>>17;random^=random<<5;
                image::Rgba(random.to_le_bytes())
            });
            let mut bytes=Vec::new();
            image::codecs::webp::WebPEncoder::new_lossless(&mut bytes).write_image(&image,w,h,Rgba8)?;
            let id=uuid::Uuid::new_v4().simple().to_string();
            let endpoint=format!("{base}/api/machines/client/images");
            let mb=1024*1024;
            let response=if w==64{
                http.post(endpoint).json(&json!({"machine_id":machine.to_hex(),"token":token,"image":STANDARD.encode(&bytes),"request_id":id})).send().await?
            }else{
                ensure!(bytes.len()>=2*mb);
                let digest=format!("{:x}",Sha256::digest(&bytes));
                let auth=|r:reqwest::RequestBuilder|r.bearer_auth(&token).header("x-porthub-machine",machine.to_hex())
                    .header("x-porthub-image-sha256",&digest).header("x-porthub-image-size",bytes.len());
                for (idx,part) in bytes.chunks(mb).enumerate(){
                    auth(http.put(format!("{endpoint}/{id}/parts/{idx}"))).body(part.to_vec()).send().await?.error_for_status()?;
                }
                auth(http.post(format!("{endpoint}/{id}/complete"))).send().await?
            };
            let meta:Value=response.error_for_status()?.json().await?;
            let path=meta["path"].as_str().context("missing public path")?;
            ensure!(path.starts_with("/i/")&&path.ends_with(".png"));
            let public=http.get(format!("{base}{path}")).send().await?.error_for_status()?;
            ensure!(public.headers()["content-type"]=="image/png");let png=public.bytes().await?;
            ensure!(image::guess_format(&png)?==image::ImageFormat::Png);
            let decoded=image::load_from_memory(&png)?.into_rgba8();
            ensure!(decoded.dimensions()==image.dimensions()&&decoded.as_raw()==image.as_raw());
        }Ok::<_,anyhow::Error>(())
    }.await;
    db.drop().await?;
    result
}
