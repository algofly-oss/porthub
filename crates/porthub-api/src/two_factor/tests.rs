use super::*;
use anyhow::{anyhow, ensure, Context, Result};
use axum::routing::get;
use std::path::Path;
use tokio_util::task::AbortOnDropHandle;

#[test]
fn rfc6238_sha1_vectors_and_skew() {
    let seed = b"12345678901234567890";
    for (sec, eight) in [
        (59, "94287082"),
        (1111111109, "07081804"),
        (1111111111, "14050471"),
        (1234567890, "89005924"),
        (2000000000, "69279037"),
        (20000000000, "65353130"),
    ] {
        assert_eq!(otp(seed, sec / 30), &eight[2..]);
        assert_eq!(
            matching_step(seed, &eight[2..], (sec as i64 + 30) * 1000),
            Some((sec / 30) as i64)
        );
        assert!(matching_step(seed, &eight[2..], (sec as i64 + 90) * 1000).is_none());
    }
    assert!(matching_step(seed, "12345a", 59_000).is_none());
}
fn err(e: ApiError) -> anyhow::Error {
    anyhow!("{} {}", e.status, e.detail)
}
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
#[ignore = "requires isolated MongoDB"]
async fn actual_login_enrollment_mfa_recovery_and_revocation() -> Result<()> {
    let db = mongodb::Client::with_uri_str(std::env::var("PORTHUB_TEST_MONGO_URI")?)
        .await?
        .database(&format!("ph_totp_{}", uuid::Uuid::new_v4().simple()));
    let app = Arc::new(App::new(Default::default(), db.clone()));
    let dir = tempfile::tempdir()?;
    app.forward_keys
        .set(porthub_forward_ssh::Master::open(&dir.path().join("seed"))?)
        .map_err(|_| anyhow!("master already set"))?;
    let result = exercise(app).await;
    db.drop().await?;
    result
}
async fn exercise(app: Arc<App>) -> Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let base = format!("http://{}", listener.local_addr()?);
    let routes = router()
        .merge(crate::routes::account::router())
        .route("/api/auth/signin", post(crate::auth::signin))
        .route("/api/auth/signout", post(crate::auth::signout))
        .route("/api/auth/me", get(crate::auth::me))
        .route("/api/auth/settings", get(crate::auth::settings))
        .layer(axum::middleware::from_fn_with_state(app.clone(), crate::auth::renew_session))
        .with_state(app.clone());
    let _server =
        AbortOnDropHandle::new(tokio::spawn(
            async move { axum::serve(listener, routes).await },
        ));
    let http = reqwest::Client::builder().timeout(std::time::Duration::from_secs(25)).build()?;
    let new_account = |name: &str| {
        let name = name.to_owned();
        let app = app.clone();
        async move {
            let password = uuid::Uuid::new_v4().to_string();
            let id = ObjectId::new();
            let mut user = accounts::hash_password(password.clone())
                .await
                .map_err(err)?;
            user.extend(doc! {"_id":id,"name":"Fixture","username":&name,"role":"user"});
            app.collection("users").insert_one(user).await?;
            let token = uuid::Uuid::new_v4().to_string();
            app.collection("user_sessions")
                .insert_one(doc! {"_id":&token,"user_id":id.to_hex()})
                .await?;
            Ok::<_, anyhow::Error>((id, password, token))
        }
    };
    if let Ok(dir) = std::env::var("PORTHUB_TOTP_BROWSER_FIXTURE_DIR") {
        let name = "browser@fixture.test";
        let (_, password, token) = new_account(name).await?;
        let dir = Path::new(&dir);
        std::fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
        let temp = dir.join("fixture.tmp");
        std::fs::write(&temp,json!({"baseUrl":base,"token":token,"cookieName":&app.config.session_cookie,"username":name,"password":password}).to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&temp, std::fs::Permissions::from_mode(0o600))?;
        }
        std::fs::rename(temp, dir.join("fixture.json"))?;
        let waited = tokio::time::timeout(std::time::Duration::from_secs(600), async {
            while !dir.join("done").is_file() {
                tokio::time::sleep(std::time::Duration::from_millis(200)).await
            }
        })
        .await;
        std::fs::remove_file(dir.join("fixture.json"))?;
        waited?;
    }
    let name = "owner@fixture.test";
    let (id, password, token) = new_account(name).await?;
    let (_, _, other) = new_account("foreign@fixture.test").await?;
    let cookie = format!("{}={token}", app.config.session_cookie);
    let foreign = format!("{}={other}", app.config.session_cookie);
    let post = |path: &str| http.post(format!("{base}/api/auth/2fa/{path}"));
    let signin = || async {
        let send = || http.post(format!("{base}/api/auth/signin"))
            .json(&json!({"username":name,"password":password})).send();
        let response = send().await?;
        if response.status() == StatusCode::TOO_MANY_REQUESTS {
            let seconds = response.headers()["retry-after"].to_str()?.parse::<u64>()?;
            ensure!((1..=6).contains(&seconds));
            tokio::time::sleep(std::time::Duration::from_secs(seconds)).await;
            return Ok::<_, anyhow::Error>(send().await?);
        }
        Ok(response)
    };
    let challenge = || async {
        let r = signin().await?.error_for_status()?;
        ensure!(
            r.headers().get(header::SET_COOKIE).is_none(),
            "first factor created a session"
        );
        let value = r.json::<Value>().await?;
        ensure!(value["requiresTwoFactor"] == true);
        Ok::<_, anyhow::Error>(
            value["challenge"]
                .as_str()
                .context("missing challenge")?
                .to_owned(),
        )
    };
    let verify = |challenge: &str, code: &str| {
        post("verify")
            .json(&json!({"challenge":challenge,"code":code}))
            .send()
    };
    let setup = post("enroll")
        .header("cookie", &cookie)
        .json(&json!({"password":password}))
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    ensure!(setup["uri"]
        .as_str()
        .unwrap()
        .starts_with("otpauth://totp/PortHub:"));
    let secret = BASE32_NOPAD.decode(setup["secret"].as_str().unwrap().as_bytes())?;
    ensure!(
        signin().await?.headers().contains_key(header::SET_COOKIE),
        "unconfirmed enrollment gated login"
    );
    // Use the accepted previous step at setup to exercise the next login immediately.
    let step = (now() / 1000 / 30) as u64;
    let enrollment = otp(&secret, step - 1);
    let current = otp(&secret, step);
    ensure!(!post("confirm")
        .header("cookie", &foreign)
        .json(&json!({"code":enrollment}))
        .send()
        .await?
        .status()
        .is_success());
    let result = post("confirm")
        .header("cookie", &cookie)
        .json(&json!({"code":enrollment}))
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    let codes = result["recoveryCodes"].as_array().context("no recovery")?;
    let challenge1 = challenge().await?;
    ensure!(verify(&challenge1, &enrollment).await?.status() == StatusCode::UNAUTHORIZED);
    let attempts = tokio::join!(verify(&challenge1, &current), verify(&challenge1, &current));
    let statuses = [attempts.0?, attempts.1?];
    ensure!(
        statuses
            .iter()
            .filter(|r| r.headers().contains_key(header::SET_COOKIE))
            .count()
            == 1
    );
    let next = challenge().await?;
    ensure!(verify(&next, &current).await?.status() == StatusCode::UNAUTHORIZED);
    ensure!(verify(&next, codes[0].as_str().unwrap())
        .await?
        .headers()
        .contains_key(header::SET_COOKIE));
    let next = challenge().await?;
    ensure!(verify(&next, codes[0].as_str().unwrap()).await?.status() == StatusCode::UNAUTHORIZED);
    let del = http
        .delete(format!("{base}/api/auth/delete"))
        .json(&json!({"username":name,"password":password}))
        .send()
        .await?;
    ensure!(del.status() == StatusCode::UNAUTHORIZED);
    let valid_cookie = statuses
        .iter()
        .find_map(|r| r.headers().get(header::SET_COOKIE))
        .context("missing verified cookie")?
        .to_str()?
        .split(';')
        .next()
        .unwrap();
    let mut valid = HeaderMap::new();
    valid.insert(header::COOKIE, valid_cookie.parse()?);
    require_session_for_deletion(&app, &valid, id)
        .await
        .map_err(err)?;
    let foreign_delete = http
        .delete(format!("{base}/api/auth/delete"))
        .header("cookie", &foreign)
        .json(&json!({"username":name,"password":password}))
        .send()
        .await?;
    ensure!(foreign_delete.status() == StatusCode::UNAUTHORIZED);
    let changed = post("recovery")
        .header("cookie", &cookie)
        .json(&json!({"code":codes[1],"password":password}))
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;
    let code = changed["recoveryCodes"][0].as_str().unwrap();
    ensure!(verify(&next, code).await?.status() == StatusCode::UNAUTHORIZED);
    let expired = challenge().await?;
    app.collection(RECORDS)
        .update_one(
            doc! {"_id":id},
            doc! {"$set":{"challenges.$[].until":date(now()-1)}},
        )
        .await?;
    ensure!(verify(&expired, code).await?.status() == StatusCode::UNAUTHORIZED);
    let next = challenge().await?;
    ensure!(verify(&next, codes[2].as_str().unwrap()).await?.status() == StatusCode::UNAUTHORIZED);
    let col = app.collection(RECORDS);
    let persisted = col
        .find_one(doc! {"_id":id})
        .await?
        .context("missing factor")?;
    let ciphertext = persisted.get_binary_generic("sealed")?;
    ensure!(
        ciphertext.len() == 48
            && !ciphertext
                .windows(secret.len())
                .any(|w| w == secret.as_slice())
    );
    ensure!(!format!("{persisted}").contains(code));
    // Move the prior test's attempt window into the past, then fill a fresh one.
    col.update_one(
        doc! {"_id":id},
        doc! {"$set":{"attempts":[date(now()-WINDOW_MS-1)]}},
    )
    .await?;
    let first = challenge().await?;
    for _ in 0..CHALLENGE_ATTEMPTS {
        ensure!(verify(&first, "invalid").await?.status() == StatusCode::UNAUTHORIZED);
    }
    ensure!(verify(&first, code).await?.status() == StatusCode::UNAUTHORIZED);
    let second = challenge().await?;
    for _ in 0..CHALLENGE_ATTEMPTS {
        ensure!(verify(&second, "invalid").await?.status() == StatusCode::UNAUTHORIZED);
    }
    let third = challenge().await?;
    ensure!(verify(&third, code).await?.status() == StatusCode::TOO_MANY_REQUESTS);
    col.update_one(
        doc! {"_id":id},
        doc! {"$set":{"attempts":[date(now()-WINDOW_MS-1)]}},
    )
    .await?;
    ensure!(
        post("disable")
            .header("cookie", &cookie)
            .json(&json!({"password":password,"code":code}))
            .send()
            .await?
            .error_for_status()?
            .json::<Value>()
            .await?["enabled"]
            == false
    );
    ensure!(signin().await?.headers().contains_key(header::SET_COOKIE));
    ensure!(verify(&next, &current).await?.status() == StatusCode::UNAUTHORIZED);
    Ok(())
}
