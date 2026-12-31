use anyhow::{ensure, Context, Result};
use axum::http::StatusCode;
use futures_util::{SinkExt, StreamExt};
use mongodb::bson::{doc, oid::ObjectId};
use serde_json::{json, Value};
use std::time::Duration;
use tokio_tungstenite::{
    connect_async,
    tungstenite::{client::IntoClientRequest, Message},
    MaybeTlsStream, WebSocketStream,
};
mod support;
use support::Case;
type Socket = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;
async fn next(socket: &mut Socket) -> Result<Value> {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let frame = socket
                .next()
                .await
                .ok_or_else(|| anyhow::anyhow!("socket closed"))??;
            if let Message::Text(text) = frame {
                let value: Value = serde_json::from_str(&text)?;
                if value["type"] == "ping" {
                    socket
                        .send(Message::Text(json!({"type":"pong"}).to_string().into()))
                        .await?;
                    continue;
                }
                return Ok(value);
            }
        }
    })
    .await?
}
async fn send(socket: &mut Socket, value: Value) -> Result<()> {
    socket.send(Message::Text(value.to_string().into())).await?;
    Ok(())
}
async fn controller(
    base: &str,
    target: &str,
    cookie: &str,
    origin: Option<&str>,
) -> Result<Socket> {
    let mut req = format!("{base}/api/keyboard/control/{target}").into_client_request()?;
    req.headers_mut().insert("cookie", cookie.parse()?);
    if let Some(origin) = origin {
        req.headers_mut().insert("origin", origin.parse()?);
    }
    Ok(connect_async(req).await?.0)
}
#[tokio::test]
#[ignore = "requires isolated MongoDB via PORTHUB_TEST_MONGO_URI"]
async fn ownership_latest_controller_acknowledgement_and_revocation() -> Result<()> {
    let case = Case::new(Default::default()).await?;
    let result:Result<()>=async{
        let(owner,cookie)=case.user("keyboard-owner@example.invalid","admin").await?;let(_,other)=case.user("keyboard-other@example.invalid","user").await?;
        let machine=ObjectId::new();let id=machine.to_hex();let token="machine-keyboard-fixture";
        case.app.collection("machines").insert_one(doc!{"_id":machine,"name":"Test desktop","token":token,"user_id":owner,"enabled":true}).await?;
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await?;let base=format!("ws://{}",listener.local_addr()?);let router=case.router.clone();let _server=tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move{axum::serve(listener,router).await}));
        ensure!(connect_async(format!("{base}/api/keyboard/host")).await.is_err());
        let mut req=format!("{base}/api/keyboard/host").into_client_request()?;req.headers_mut().insert("x-porthub-machine-id",id.parse()?);req.headers_mut().insert("authorization",format!("Bearer {token}").parse()?);
        let(mut host,_)=connect_async(req).await?;ensure!(next(&mut host).await?["type"]=="ready");
        ensure!(controller(&base,&id,&other,None).await.is_err(),"network visibility must not confer HID ownership");
        ensure!(controller(&base,&id,&cookie,Some("https://foreign.invalid")).await.is_err(),"cross-origin management must fail");
        let mut client=controller(&base,&id,&cookie,None).await?;let ready=next(&mut client).await?;ensure!(ready["type"]=="ready");let start=next(&mut host).await?;ensure!(start["type"]=="start");
        let mut replacement=controller(&base,&id,&cookie,None).await?;
        let replacement_ready=next(&mut replacement).await?;
        ensure!(replacement_ready["type"]=="ready" && replacement_ready["session"]!=ready["session"]);
        let new_start=next(&mut host).await?;
        ensure!(new_start["type"]=="start" && new_start["session"]==replacement_ready["session"]);
        // A late command from the previous device must never reach the host.
        let _=send(&mut client,json!({"type":"input","input":{"id":uuid::Uuid::new_v4().to_string(),"command":{"type":"text","text":"STALE-CONTROLLER"}}})).await;
        let (notice,reason)=classified_close(&mut client,true,Duration::from_secs(5)).await?;
        ensure!(notice.as_ref().is_some_and(|n|n["cause"]=="replaced" && n["phase"]=="controller"));
        ensure!(reason=="keyboard:controller:replaced");
        let mut client=replacement;
        let start=new_start;
        ensure!(controller(&base,&id,&other,None).await.is_err(),"another account cannot take over");
        ensure!(controller(&base,&id,&cookie,Some("https://foreign.invalid")).await.is_err(),"cross-origin takeover remains forbidden");
        let input=json!({"id":uuid::Uuid::new_v4().to_string(),"command":{"type":"clipboard","text":"https://example.invalid/link","paste":true}});
        send(&mut client,json!({"type":"input","input":input})).await?;let forwarded=next(&mut host).await?;ensure!(forwarded["input"]==input && forwarded["session"]==start["session"]);
        send(&mut host,json!({"type":"ack","session":start["session"],"ack":{"id":input["id"],"ok":true}})).await?;let ack=next(&mut client).await?;ensure!(ack["ack"]["id"]==input["id"]);
        send(&mut client,json!({"type":"input","input":{"id":uuid::Uuid::new_v4().to_string(),"command":{"type":"text","text":"x".repeat(8193)}}})).await?;ensure!(next(&mut client).await?["type"]=="error");
        send(&mut client,json!({"type":"direct_offer","description":"{\"type\":\"offer\",\"sdp\":\"test\"}"})).await?;ensure!(next(&mut host).await?["type"]=="direct_offer");
        client.close(None).await?;ensure!(next(&mut host).await?["type"]=="stop");host.close(None).await?;
        let board=case.status("POST","/api/keyboard/devices",&cookie,json!({"name":"USB keyboard"}),StatusCode::OK).await?;let board_id=board["id"].as_str().unwrap();
        let row=case.app.collection("keyboard_devices").find_one(doc!{"_id":board_id}).await?.unwrap();ensure!(!row.contains_key("token")&&row.get_str("token_hash")?.len()==64);
        case.status("DELETE",&format!("/api/keyboard/devices/{board_id}"),&other,Value::Null,StatusCode::CONFLICT).await?;
        let mut request=format!("{base}/api/keyboard/device/{board_id}").into_client_request()?;request.headers_mut().insert("authorization",format!("Bearer {}",board["token"].as_str().unwrap()).parse()?);let(mut device,_)=connect_async(request).await?;ensure!(next(&mut device).await?["type"]=="ready");
        let listed=case.status("GET","/api/keyboard/targets",&cookie,Value::Null,StatusCode::OK).await?;ensure!(!listed.to_string().contains(board["token"].as_str().unwrap()));
        case.status("DELETE",&format!("/api/keyboard/devices/{board_id}"),&cookie,Value::Null,StatusCode::OK).await?;
        ensure!(tokio::time::timeout(Duration::from_secs(3),device.next()).await?.is_some());
        let settings=case.status("GET","/api/keyboard/speech",&cookie,Value::Null,StatusCode::OK).await?;ensure!(settings["loaded"]==false && settings["settings"]["enabled"]==true && settings["settings"]["model"]=="tinyasr-en");
        let assets = "/api/keyboard/speech/tinyasr/v1";
        case.status("GET",&format!("{assets}/english"),"",Value::Null,StatusCode::UNAUTHORIZED).await?;
        case.status("GET",&format!("{assets}/unknown"),&cookie,Value::Null,StatusCode::NOT_FOUND).await?;
        case.status("POST","/api/keyboard/speech/models/tinyasr-en/download",&cookie,Value::Null,StatusCode::BAD_REQUEST).await?;
        if std::env::var_os("PORTHUB_TINYASR_DIR").is_some() {
            let client = reqwest::Client::new();
            let base = base.replace("ws://", "http://");
            for (name, size) in [("english", 33_400_935), ("vad", 1_936_861), ("wasm", 885_977)] {
                let response = client.get(format!("{base}{assets}/{name}"))
                    .header("cookie", &cookie).send().await?.error_for_status()?;
                ensure!(response.headers()["cache-control"].to_str()?.contains("private"));
                let data = response.bytes().await?;
                ensure!(data.len() == size, "unexpected {name} size {}",data.len());
            }
        }
        case.status("PATCH","/api/keyboard/speech",&other,json!({"enabled":false,"model":"tinyasr-en","engine":"cpu"}),StatusCode::FORBIDDEN).await?;
        let disabled=case.status("PATCH","/api/keyboard/speech",&cookie,json!({"enabled":false,"model":"moonshine-tiny","engine":"cpu"}),StatusCode::OK).await?;ensure!(disabled["loaded"]==false && disabled["settings"]["enabled"]==false);
        case.status("GET",&format!("{assets}/wasm"),&cookie,Value::Null,StatusCode::CONFLICT).await?;
        let saved=case.app.collection("settings").find_one(doc!{"_id":"keyboard_speech"}).await?.unwrap();ensure!(saved.get_document("settings")?.get_bool("enabled")==Ok(false));
        Ok(())
    }.await;
    case.db.drop().await?;
    result
}

async fn diagnostic_host(base: &str, id: &str, token: &str) -> Result<Socket> {
    let mut req=format!("{base}/api/keyboard/host").into_client_request()?;
    req.headers_mut().insert("x-porthub-machine-id",id.parse()?);
    req.headers_mut().insert("authorization",format!("Bearer {token}").parse()?);
    let (mut host,_)=connect_async(req).await?;
    ensure!(next(&mut host).await?["type"]=="ready");
    Ok(host)
}
async fn classified_close(socket:&mut Socket, answer_ping:bool, bound:Duration)->Result<(Option<Value>,String)> {
    tokio::time::timeout(bound,async {
        let mut notice=None;
        let mut last_kind="none";let mut pongs=0;
        while let Some(frame)=socket.next().await {
            match frame.with_context(||format!("classified close: receive frame; notice_seen={} last_kind={last_kind} pongs={pongs}",notice.is_some()))? {
                Message::Text(text)=>{
                    let value:Value=serde_json::from_str(&text)?;
                    last_kind=if value["type"]=="ping"{"ping"}else if value["type"]=="closed"{"closed"}else{"other"};
                    if value["type"]=="ping" && answer_ping {send(socket,json!({"type":"pong"})).await.context("classified close: send heartbeat response")?;pongs+=1;}
                    if value["type"]=="closed" {notice=Some(value);}
                }
                Message::Close(Some(frame))=>{ensure!(u16::from(frame.code)==1000);socket.flush().await.context("classified close: acknowledge close handshake")?;return Ok((notice,frame.reason.to_string()));}
                _=>{}
            }
        }
        anyhow::bail!("Missing classified close handshake")
    }).await?
}
#[derive(Clone,Default)]
struct DiagnosticLog(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
impl std::io::Write for DiagnosticLog {
    fn write(&mut self, bytes:&[u8])->std::io::Result<usize>{let mut data=self.0.lock().unwrap();if data.len()+bytes.len()>65536{return Err(std::io::Error::other("diagnostic test log exceeded bound"));}data.extend_from_slice(bytes);Ok(bytes.len())}
    fn flush(&mut self)->std::io::Result<()>{Ok(())}
}
impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for DiagnosticLog {type Writer=Self;fn make_writer(&'a self)->Self{self.clone()}}
#[tokio::test]
#[ignore="requires isolated MongoDB via PORTHUB_TEST_MONGO_URI"]
async fn actual_control_classifies_invalid_frames_and_host_end_without_exposing_payloads()->Result<()> {
    let logs=DiagnosticLog::default();
    // Upgraded HTTP tasks may outlive a thread-local tracing scope. Capture the
    // fixed keyboard target for this test process, including spawned handlers.
    tracing::subscriber::set_global_default(tracing_subscriber::fmt().with_env_filter("porthub_api::keyboard=info").with_ansi(false).without_time().with_writer(logs.clone()).finish()).context("install diagnostic test-process subscriber")?;
    let case=Case::new(Default::default()).await?;
    let result:Result<()>=async {
        let (owner,cookie)=case.user("keyboard-end-categories@example.invalid","admin").await?;
        let machine=ObjectId::new();let id=machine.to_hex();let token="owned-diagnostic-host";
        case.app.collection("machines").insert_one(doc!{"_id":machine,"user_id":owner,"name":"Owned diagnostic desktop","token":token,"enabled":true}).await?;
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await?;let base=format!("ws://{}",listener.local_addr()?);let router=case.router.clone();
        let _server=tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {axum::serve(listener,router).await}));
        let mut host=diagnostic_host(&base,&id,token).await?;
        for (frame,cause) in [(Message::Binary(b"SECRET frame /private/path".to_vec().into()),"frame"),(Message::Text("not-json SECRET token".into()),"json")] {
            let mut client=controller(&base,&id,&cookie,None).await?;ensure!(next(&mut client).await?["type"]=="ready");
            let start=next(&mut host).await?;ensure!(start["type"]=="start");
            // The real API forwards/ACKs two valid releases before the bad frame.
            for _ in 0..2 {
                let input=json!({"id":uuid::Uuid::new_v4().to_string(),"command":{"type":"release_all"}});
                send(&mut client,json!({"type":"input","input":input})).await?;
                let received=next(&mut host).await?;
                let parsed:porthub_components::keyboard::Input=serde_json::from_value(received["input"].clone())?;parsed.validate()?;
                ensure!(matches!(parsed.command,porthub_components::keyboard::Command::ReleaseAll{}));
                send(&mut host,json!({"type":"ack","session":start["session"],"ack":{"id":parsed.id,"ok":true}})).await?;
                ensure!(next(&mut client).await?["ack"]["ok"]==true);
            }
            client.send(frame).await.with_context(||format!("controller {cause}: inject invalid frame"))?;
            let (notice,reason)=classified_close(&mut client,true,Duration::from_secs(5)).await.with_context(||format!("controller {cause}: observe close category"))?;
            ensure!(notice.is_none()&&reason==format!("keyboard:controller:{cause}")&&!reason.contains("SECRET"));
            ensure!(next(&mut host).await.with_context(||format!("controller {cause}: observe host stop"))?["type"]=="stop","exact session teardown remains intact");
        }
        for mode in 0..3 {
            let mut client=controller(&base,&id,&cookie,None).await?;ensure!(next(&mut client).await?["type"]=="ready");ensure!(next(&mut host).await?["type"]=="start");
            if mode==2 {drop(host);}else if mode==1 {host.send(Message::Text("SECRET not-json /private/path".into())).await.context("host json: inject invalid frame")?;}else{host.close(None).await.context("host closed: initiate close")?;}
            let(notice,reason)=classified_close(&mut client,true,Duration::from_secs(5)).await.with_context(||format!("host mode {mode}: observe controller close"))?;
            let notice=notice.ok_or_else(||anyhow::anyhow!("Missing host termination notice"))?;
            ensure!(notice["phase"]=="host"&&notice["cause"]==match mode{0=>"closed",1=>"json",_=>"transport"});
            ensure!(notice.as_object().unwrap().len()==4&&notice["error"]=="VKeyboard disconnected"&&!notice.to_string().contains("SECRET")&&reason=="keyboard:controller:host_ended");
            host=diagnostic_host(&base,&id,token).await.with_context(||format!("host mode {mode}: reconnect host"))?;
        }
        let log=String::from_utf8(logs.0.lock().unwrap().clone())?;
        for cause in ["frame","json","closed","transport"] {ensure!(log.contains(&format!("cause=\"{cause}\"")),"Missing actual fixed termination trace {cause}; bytes={}",log.len());}
        ensure!(log.contains("VKeyboard connection ended")&&!log.contains("SECRET")&&!log.contains("private/path")&&!log.contains(token));
        Ok(())
    }.await;case.db.drop().await?;result
}
#[tokio::test]
#[ignore="requires isolated MongoDB via PORTHUB_TEST_MONGO_URI"]
async fn actual_control_rechecks_authorization_and_classifies_revocation()->Result<()> {
    let case=Case::new(Default::default()).await?;
    let result:Result<()>=async {
        let(owner,cookie)=case.user("keyboard-end-auth@example.invalid","admin").await?;
        let machine=ObjectId::new();let id=machine.to_hex();let token="owned-auth-host";
        case.app.collection("machines").insert_one(doc!{"_id":machine,"user_id":owner,"name":"Owned auth desktop","token":token,"enabled":true}).await?;
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await?;let base=format!("ws://{}",listener.local_addr()?);let router=case.router.clone();let _server=tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {axum::serve(listener,router).await}));
        let mut host=diagnostic_host(&base,&id,token).await?;let mut client=controller(&base,&id,&cookie,None).await?;ensure!(next(&mut client).await?["type"]=="ready");ensure!(next(&mut host).await?["type"]=="start");
        let session=cookie.strip_prefix("porthub_session=").unwrap();
        case.app.collection("user_sessions").update_one(doc!{"_id":session},doc!{"$set":{"revoked_at":mongodb::bson::DateTime::now()}}).await?;
        let(_,reason)=classified_close(&mut client,true,Duration::from_secs(25)).await?;ensure!(reason=="keyboard:controller:authorization");
        ensure!(next(&mut host).await?["type"]=="stop");host.close(None).await?;Ok(())
    }.await;case.db.drop().await?;result
}
#[tokio::test]
#[ignore="requires isolated MongoDB via PORTHUB_TEST_MONGO_URI"]
async fn actual_control_idle_deadline_classified_without_extending_session()->Result<()> {
    let case=Case::new(Default::default()).await?;
    let result:Result<()>=async {
        let(owner,cookie)=case.user("keyboard-end-idle@example.invalid","admin").await?;
        let machine=ObjectId::new();let id=machine.to_hex();let token="owned-idle-host";
        case.app.collection("machines").insert_one(doc!{"_id":machine,"user_id":owner,"name":"Owned idle desktop","token":token,"enabled":true}).await?;
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await?;let base=format!("ws://{}",listener.local_addr()?);let router=case.router.clone();let _server=tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {axum::serve(listener,router).await}));
        let mut host=diagnostic_host(&base,&id,token).await?;let mut client=controller(&base,&id,&cookie,None).await?;ensure!(next(&mut client).await?["type"]=="ready");ensure!(next(&mut host).await?["type"]=="start");
        let host_task=tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
            while let Some(frame)=host.next().await {
                if let Message::Text(text)=frame? {
                    let value:Value=serde_json::from_str(&text)?;
                    if value["type"]=="ping" {send(&mut host,json!({"type":"pong"})).await?;}
                    if value["type"]=="stop" {host.close(None).await?;return Ok::<_,anyhow::Error>(());}
                }
            }
            anyhow::bail!("Desktop disappeared before controller idle teardown")
        }));
        // Leave browser pings unanswered, but keep the desktop host alive.
        let(_,reason)=classified_close(&mut client,false,Duration::from_secs(85)).await?;ensure!(reason=="keyboard:controller:idle");host_task.await??;Ok(())
    }.await;case.db.drop().await?;result
}

#[tokio::test]
#[ignore="requires isolated MongoDB via PORTHUB_TEST_MONGO_URI"]
async fn closing_control_drains_late_heartbeat_without_replaying_post_stop_input()->Result<()> {
    let case=Case::new(Default::default()).await?;
    let result:Result<()>=async {
        let(owner,cookie)=case.user("keyboard-end-drain@example.invalid","admin").await?;
        let machine=ObjectId::new();let id=machine.to_hex();let token="owned-drain-host";
        case.app.collection("machines").insert_one(doc!{"_id":machine,"user_id":owner,"name":"Owned closing desktop","token":token,"enabled":true}).await?;
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await?;let base=format!("ws://{}",listener.local_addr()?);let router=case.router.clone();let _server=tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {axum::serve(listener,router).await}));
        let mut host=diagnostic_host(&base,&id,token).await?;let mut client=controller(&base,&id,&cookie,None).await?;ensure!(next(&mut client).await?["type"]=="ready");ensure!(next(&mut host).await?["type"]=="start");
        client.send(Message::Text("invalid-json".into())).await.context("drain: trigger existing malformed-frame rejection")?;
        ensure!(next(&mut host).await?["type"]=="stop","termination must stop the old input session before drain");
        // Simulate application frames already in flight while the server's
        // close frame travels back. They must never acquire input authority.
        send(&mut client,json!({"type":"pong"})).await.context("drain: late heartbeat")?;
        send(&mut client,json!({"type":"input","input":{"id":uuid::Uuid::new_v4().to_string(),"command":{"type":"release_all"}}})).await.context("drain: post-stop input")?;
        let(_,reason)=classified_close(&mut client,false,Duration::from_secs(5)).await.context("drain: typed close handshake")?;
        ensure!(reason=="keyboard:controller:json");
        ensure!(tokio::time::timeout(Duration::from_millis(100),next(&mut host)).await.is_err(),"post-stop input or duplicate stop was forwarded during close");
        host.close(None).await?;Ok(())
    }.await;case.db.drop().await?;result
}
