use super::*;
use anyhow::{ensure, Result};
use crate::domain::accounts;
use axum::{body::{Body,to_bytes}, http::Request};
use tower::ServiceExt;

async fn call(r: &Router, method: &str, path: &str, cookie: &str, grant: &str, body: Value) -> Result<(StatusCode,HeaderMap,Value)> {
    let req = Request::builder().method(method).uri(path).header("content-type","application/json").header("cookie",cookie).header("host","test.invalid").header("x-porthub-secret-access",grant).body(Body::from(body.to_string()))?;
    let res = r.clone().oneshot(req).await?;
    let status=res.status(); let headers=res.headers().clone();
    let data=serde_json::from_slice(&to_bytes(res.into_body(),2*1024*1024).await?)?;
    Ok((status,headers,data))
}
#[tokio::test]
#[ignore="requires isolated MongoDB via PORTHUB_TEST_MONGO_URI"]
async fn disclosure_is_scoped_rate_limited_and_revocable() -> Result<()> {
    let db=mongodb::Client::with_uri_str(std::env::var("PORTHUB_TEST_MONGO_URI")?).await?.database(&format!("ph_disclosure_{}",uuid::Uuid::new_v4().simple()));
    let app=Arc::new(App::new(Default::default(),db.clone()));
    let dir=tempfile::tempdir()?;
    app.forward_keys.set(porthub_forward_ssh::Master::open(&dir.path().join("master"))?).map_err(|_|anyhow::anyhow!("master"))?;
    let result=exercise(app).await;
    db.drop().await?;
    result
}
async fn exercise(app:Arc<App>) -> Result<()> {
    let user=ObjectId::new(); let foreign=ObjectId::new();
    let mut u=accounts::hash_password("owner-password".into()).await.map_err(|e|anyhow::anyhow!("{}",e.detail))?;
    u.extend(doc! {"_id":user,"username":"owner@fixture.test","role":"admin"});
    app.collection("users").insert_many([u,doc! {"_id":foreign,"username":"foreign@fixture.test"}]).await?;
    for (token,id) in [("owner",user),("second-browser",user),("foreign",foreign)] { app.collection("user_sessions").insert_one(doc! {"_id":token,"user_id":id.to_hex()}).await?; }
    let cookie=format!("{}=owner",app.config.session_cookie); let other=format!("{}=foreign",app.config.session_cookie); let second=format!("{}=second-browser",app.config.session_cookie);
    let r=router().merge(auth::two_factor::router()).merge(crate::registered_ssh::router()).merge(crate::routes::machines::router()).with_state(app.clone());
    let unlock=|scope:&str,proof:&str|json!({"scope":scope,"proof":proof});
    let mid=ObjectId::new(); let scope=format!("machine:{mid}"); let path=format!("/api/machines/command/{mid}");
    app.collection("machines").insert_one(doc! {"_id":mid,"user_id":user,"name":"Fixture","token":"machine-secret","client_version":"","last_seen_at":Bson::Null}).await?;
    let (status,h,data)=call(&r,"GET",&path,&cookie,"",json!(null)).await?;
    ensure!(status.is_success(),"fresh command {status}: {data}"); ensure!(h["cache-control"]=="private, no-store"); ensure!(data["data"]["machine"].get("token").is_none());
    app.collection("machines").update_one(doc! {"_id":mid},doc! {"$set":{"has_registered":true,"enabled":false}}).await?;
    ensure!(call(&r,"GET",&path,&cookie,"",json!(null)).await?.0==StatusCode::FORBIDDEN);
    ensure!(call(&r,"POST","/api/machines/refresh-token",&cookie,"",json!({"data_id":mid.to_hex()})).await?.0==StatusCode::FORBIDDEN);
    ensure!(call(&r,"POST","/api/auth/secret-access",&cookie,"",unlock(&scope,"wrong")).await?.0==StatusCode::UNAUTHORIZED);
    ensure!(call(&r,"POST","/api/auth/secret-access",&other,"",unlock(&scope,"owner-password")).await?.0==StatusCode::NOT_FOUND);
    let (status,_,g)=call(&r,"POST","/api/auth/secret-access",&cookie,"",unlock(&scope,"owner-password")).await?; ensure!(status.is_success(),"{g}"); let grant=g["token"].as_str().unwrap();
    ensure!(call(&r,"GET",&path,&cookie,grant,json!(null)).await?.0.is_success());
    ensure!(call(&r,"GET",&path,&second,grant,json!(null)).await?.0==StatusCode::FORBIDDEN);
    ensure!(call(&r,"GET",&path,&other,grant,json!(null)).await?.0.is_client_error());
    let (status,_,host)=call(&r,"POST","/api/ssh-hosts",&cookie,"",json!({"name":"SSH fixture","host":"localhost","port":22,"username":"fixture","method":"password","password":"ssh-secret","jumpHosts":[]})).await?; ensure!(status.is_success(),"{host}");
    let hid=host["id"].as_str().unwrap(); let hp=format!("/api/ssh-hosts/{hid}/credentials"); let hs=format!("ssh-host:{hid}");
    ensure!(!host.to_string().contains("ssh-secret"));
    ensure!(call(&r,"GET",&hp,&cookie,grant,json!(null)).await?.0==StatusCode::FORBIDDEN);
    let (_,_,g)=call(&r,"POST","/api/auth/secret-access",&cookie,"",unlock(&hs,"owner-password")).await?; let sg=g["token"].as_str().unwrap();
    let (status,headers,secrets)=call(&r,"GET",&hp,&cookie,sg,json!(null)).await?; ensure!(status.is_success(),"{secrets}"); ensure!(headers["cache-control"]=="private, no-store"); ensure!(secrets["entries"][0]["credential"]["password"]=="ssh-secret");
    let (_,_,metadata)=call(&r,"GET",&format!("/api/ssh-hosts/{hid}"),&cookie,"",json!(null)).await?; ensure!(!metadata.to_string().contains("ssh-secret"));
    // Expired grant and account password changes invalidate disclosure.
    app.collection("user_sessions").update_one(doc! {"_id":"owner"},doc! {"$set":{"secret_access.$[].until":DateTime::from_millis(1)}}).await?;
    ensure!(call(&r,"GET",&hp,&cookie,sg,json!(null)).await?.0==StatusCode::FORBIDDEN);
    let (_,_,g)=call(&r,"POST","/api/auth/secret-access",&cookie,"",unlock(&hs,"owner-password")).await?; let sg=g["token"].as_str().unwrap();
    let changed=accounts::hash_password("new-password".into()).await.map_err(|e|anyhow::anyhow!("{}",e.detail))?;
    app.collection("users").update_one(doc! {"_id":user},doc! {"$set":changed}).await?;
    ensure!(call(&r,"GET",&hp,&cookie,sg,json!(null)).await?.0==StatusCode::FORBIDDEN);
    // Enroll TOTP through real endpoints. A password can no longer disclose secrets.
    let (status,_,setup)=call(&r,"POST","/api/auth/2fa/enroll",&cookie,"",json!({"password":"new-password"})).await?; ensure!(status.is_success(),"{setup}");
    let secret=data_encoding::BASE32_NOPAD.decode(setup["secret"].as_str().unwrap().as_bytes())?;
    let step=DateTime::now().timestamp_millis() as u64/30_000;
    let otp=|step:u64| { let h=ring::hmac::sign(&ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,&secret),&step.to_be_bytes()); let b=h.as_ref();let offset=(b[19]&15) as usize;format!("{:06}",(u32::from_be_bytes(b[offset..offset+4].try_into().unwrap())&0x7fffffff)%1_000_000) };
    let (status,_,setup)=call(&r,"POST","/api/auth/2fa/confirm",&cookie,"",json!({"code":otp(step-1)})).await?; ensure!(status.is_success(),"{setup}");
    ensure!(call(&r,"GET","/api/auth/secret-access",&cookie,"",json!(null)).await?.2["method"]=="totp");
    ensure!(call(&r,"POST","/api/auth/secret-access",&cookie,"",unlock(&hs,"new-password")).await?.0==StatusCode::UNAUTHORIZED);
    app.collection("account_authenticators").update_one(doc! {"_id":user},doc! {"$set":{"attempts":[]}}).await?;
    let (status,_,g)=call(&r,"POST","/api/auth/secret-access",&cookie,"",unlock(&hs,&otp(step))).await?; ensure!(status.is_success(),"{g}");
    ensure!(call(&r,"GET",&hp,&cookie,g["token"].as_str().unwrap(),json!(null)).await?.0.is_success());
    ensure!(call(&r,"POST","/api/auth/secret-access",&cookie,"",unlock(&hs,&otp(step))).await?.0==StatusCode::UNAUTHORIZED);
    for _ in 0..8 { let _=call(&r,"POST","/api/auth/secret-access",&cookie,"",unlock(&hs,"000000")).await?; }
    ensure!(call(&r,"POST","/api/auth/secret-access",&cookie,"",unlock(&hs,"000000")).await?.0==StatusCode::TOO_MANY_REQUESTS);
    app.collection("user_sessions").update_one(doc! {"_id":"owner"},doc! {"$set":{"revoked_at":DateTime::now()}}).await?;
    ensure!(call(&r,"GET",&hp,&cookie,g["token"].as_str().unwrap(),json!(null)).await?.0.is_client_error());
    Ok(())
}
