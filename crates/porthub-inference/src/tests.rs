use std::collections::HashSet;

use axum::{
    body::Body,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde_json::{json, Value};

use super::*;

async fn listen(router: Router) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (url, task)
}

async fn upstream(headers: HeaderMap, Json(body): Json<Value>) -> Response {
    assert_eq!(headers["authorization"], "Bearer fixture-provider");
    assert_eq!(body["model"], "physical-model");
    assert_eq!(body["messages"][0]["content"], "Gateway fixture skill");
    if body["stream"] == true {
        assert_eq!(body["stream_options"]["include_usage"], true);
        return (
            [(header::CONTENT_TYPE, "text/event-stream")],
            Body::from(concat!(
                "data: {\"model\":\"physical-model\",\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\n",
                "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":1}}\n\n",
                "data: [DONE]\n\n"
            )),
        ).into_response();
    }
    Json(json!({"model":"physical-model","choices":[{"message":{"content":"ok"}}]})).into_response()
}

async fn test_database() -> mongodb::Database {
    let uri = std::env::var("PORTHUB_TEST_MONGO_URI")
        .expect("Set PORTHUB_TEST_MONGO_URI to an isolated test MongoDB");
    mongodb::Client::with_uri_str(uri)
        .await
        .unwrap()
        .database(&format!("inference_test_{}", store::id()))
}

#[tokio::test]
#[ignore = "requires a disposable MongoDB"]
async fn named_gateway_handles_saved_credentials_streams_and_usage() {
    let (worker, worker_task) = listen(
        Router::new()
            .route(
                "/v1/models",
                get(|| async { Json(json!({"data":[{"id":"physical-model"}]})) }),
            )
            .route("/v1/chat/completions", post(upstream)),
    )
    .await;
    let db = test_database().await;
    let temp = tempfile::tempdir().unwrap();
    let owner = "a".repeat(24);
    let worker = format!("{worker}/v1");
    let app = Arc::new(
        App::new(
            &db,
            temp.path(),
            Private {
                fixed: [(worker.clone(), String::new())].into(),
                ..Private::default()
            },
            HashSet::from([format!("peer:{owner}")]),
            None,
            "https://private.example".into(),
        )
        .await
        .unwrap(),
    );
    let site = Site {
        app: app.clone(),
        namespace: "peer",
        origin: Some("https://gateway.example".into()),
        control: true,
        started: stamp(),
    };
    let (gateway, gateway_task) = listen(site.clone().router()).await;
    let (primary, primary_task) = listen(
        Site {
            namespace: "",
            ..site.clone()
        }
        .router(),
    )
    .await;
    let (private, private_task) = listen(
        Site {
            control: false,
            ..site
        }
        .router(),
    )
    .await;
    let client = Client::new();

    let create = json!({"name":"Deep inference","public":true,
        "skills":[{"name":"Fixture","text":"Gateway fixture skill","enabled":true}],
        "providers":[{"id":"worker","name":"Worker","url":worker,"credential":"fixture-provider"}],
        "routes":[{"alias":"model","model":"physical-model","provider":"worker","local_only":true,"context":131072,"tools":true}]});
    let response = client
        .post(format!("{gateway}/manage/gateways"))
        .header("x-inference-owner", &owner)
        .json(&create)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let config: Value = response.json().await.unwrap();
    assert_eq!(config["slug"], "deep");
    assert_eq!(config["providers"][0]["authenticated"], true);
    assert!(config["providers"][0].get("credential").is_none());
    let gid = config["id"].as_str().unwrap();
    let admin = format!("{gateway}/manage/gateways/{gid}");
    let models = format!("{gateway}/named/deep/v1/models");
    assert_eq!(
        client.get(&models).send().await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        client
            .get(format!("{primary}/named/deep/v1/models"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        client
            .get(format!("{private}/manage/gateways"))
            .header("x-inference-owner", &owner)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    let response: Value = client
        .post(format!("{admin}/keys"))
        .header("x-inference-owner", &owner)
        .json(&json!({"name":"fixture","aliases":["model"],"local_only":true}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let key = response["key"].as_str().unwrap();
    let listed: Value = client
        .get(&models)
        .bearer_auth(key)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(listed["data"][0]["max_model_len"], 131072);
    let base = format!("{gateway}/named/deep/v1/chat/completions");
    let mut request = json!({"model":"model","messages":[{"role":"user","content":"Test"}]});
    let completion: Value = client
        .post(&base)
        .json(&request)
        .bearer_auth(key)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(completion["model"], "model");
    request["stream"] = json!(true);
    let stream = client
        .post(&base)
        .json(&request)
        .bearer_auth(key)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(stream.contains("\"model\":\"model\""));
    assert!(stream.contains("data: [DONE]"));
    let history: Value = client
        .get(format!("{admin}/usage"))
        .header("x-inference-owner", &owner)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(history["totals"]["requests"], 2);
    assert_eq!(history["totals"]["output"], 1);
    assert_eq!(history["active"], 0);

    let catalog: Value = client
        .get(format!("{gateway}/manage/gateways"))
        .header("x-inference-owner", &owner)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let kid = catalog["gateways"][0]["keys"][0]["id"].as_str().unwrap();
    let revealed: Value = client
        .post(format!("{gateway}/disclose/{gid}/keys/{kid}"))
        .header("x-inference-owner", &owner)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(revealed["key"], key);
    assert_eq!(
        client
            .delete(format!("{admin}/keys/{kid}"))
            .header("x-inference-owner", &owner)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .get(&models)
            .bearer_auth(key)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    let mut updated = config;
    updated["routes"][0]["context"] = json!(65536);
    let response = client
        .put(&admin)
        .header("x-inference-owner", &owner)
        .json(&updated)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let response = client
        .put(&admin)
        .header("x-inference-owner", &owner)
        .json(&updated)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    for task in [private_task, primary_task, gateway_task, worker_task] {
        task.abort();
    }
    db.drop().await.unwrap();
}

#[test]
fn cloud_address_policy_blocks_local_and_reserved_addresses() {
    for input in [
        "127.0.0.1",
        "10.0.0.1",
        "100.110.0.1",
        "169.254.169.254",
        "::1",
        "::ffff:8.8.8.8",
        "2001:db8::1",
        "fe80::1",
        "fc00::1",
        "64:ff9b::a00:1",
    ] {
        assert!(!public_ip(input.parse().unwrap()), "{input}");
    }
    for input in ["8.8.8.8", "2001:4860:4860::8888"] {
        assert!(public_ip(input.parse().unwrap()), "{input}");
    }
}

#[tokio::test]
#[ignore = "requires a disposable MongoDB"]
async fn sqlite_import_is_repeatable_and_preserves_existing_credentials() {
    use mongodb::bson::doc;
    use rusqlite::{params, Connection};

    let db = test_database().await;
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("gateways.db");
    let key = fernet::Fernet::generate_key();
    let cipher = fernet::Fernet::new(&key).unwrap();
    fs::write(temp.path().join("provider.key"), key).unwrap();
    let owner = "a".repeat(24);
    let gateway = json!({"name":"Deep inference","public":true,
        "providers":[{"id":"worker","name":"Worker","url":"http://127.0.0.1:8080/v1","local":true}],
        "routes":[{"alias":"model","model":"physical","provider":"worker","context":131072,"local_only":true}]});
    let bearer = "phg_existing_fixture";
    {
        let sql = Connection::open(&path).unwrap();
        sql.execute_batch(include_str!("schema.sql")).unwrap();
        for (id, owner, site) in [
            ("primary", owner.clone(), ""),
            ("peer", format!("peer:{owner}"), "peer"),
        ] {
            sql.execute(
                "INSERT INTO gateways VALUES(?,?,?,?)",
                params![id, owner, gateway.to_string(), 19],
            )
            .unwrap();
            sql.execute(
                "INSERT INTO gateway_slugs VALUES(?,?,?)",
                params![id, site, "deep"],
            )
            .unwrap();
        }
        sql.execute(
            "INSERT INTO keys VALUES(?,?,?,?,?,?,?,NULL)",
            params![
                "active",
                "peer",
                "OpenCode",
                store::digest(bearer),
                &bearer[..11],
                json!({"aliases":["model"],"local_only":true,"rpm":60,"concurrency":4}).to_string(),
                stamp() + 3600
            ],
        )
        .unwrap();
        sql.execute(
            "INSERT INTO client_secrets VALUES(?,?)",
            params!["active", cipher.encrypt(bearer.as_bytes()).into_bytes()],
        )
        .unwrap();
        sql.execute(
            "INSERT INTO credentials VALUES(?,?,?)",
            params![
                "peer",
                "worker",
                cipher.encrypt(b"worker-credential").into_bytes()
            ],
        )
        .unwrap();
        sql.execute(
            "INSERT INTO gateway_groups VALUES(?,?,?)",
            params!["group", format!("peer:{owner}"), "Deep clients"],
        )
        .unwrap();
        sql.execute(
            "INSERT INTO gateway_group_members VALUES(?,?)",
            params!["group", "peer"],
        )
        .unwrap();
        sql.execute(
            "INSERT INTO initial_gateway VALUES(?)",
            params![format!("peer:{owner}")],
        )
        .unwrap();
        sql.execute("INSERT INTO usage (id,gateway,stamp,key_id,alias,provider,status,ms,ttft,input,output) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            params!["usage","peer",stamp(),"active","model","worker",200,200,100,42,12]).unwrap();
    }
    let bytes = fs::read(&path).unwrap();
    let store = Store::open(&db, temp.path()).await.unwrap();
    let record = store.by_slug("peer", "deep").await.unwrap().unwrap();
    assert_eq!(record.id, "peer");
    assert_eq!(
        store.by_slug("", "deep").await.unwrap().unwrap().id,
        "primary"
    );
    assert_eq!(record.revision, 19);
    assert_eq!(record.config.routes[0].context, 131072);
    assert_eq!(record.authenticate(bearer).unwrap().id, "active");
    assert_eq!(
        store.secret(&record, "keys", "active").unwrap().as_deref(),
        Some(bearer)
    );
    assert_eq!(
        store
            .secret(&record, "providers", "worker")
            .unwrap()
            .as_deref(),
        Some("worker-credential")
    );
    assert_eq!(
        store
            .group_list(&record.owner, &store.list(&record.owner).await.unwrap())
            .await
            .unwrap()[0]["members"],
        json!(["peer"])
    );
    let report = store.usage_report("peer", &HashMap::new()).await.unwrap();
    assert_eq!(report["totals"]["output"], 12);
    assert_eq!(report["totals"]["cached"], serde_json::Value::Null);
    assert_eq!(report["requests"][0]["id"], "usage");
    assert_eq!(
        store
            .metadata
            .find_one(doc! {"_id":"sqlite-v1"})
            .await
            .unwrap()
            .unwrap()
            .get_bool("complete"),
        Ok(true)
    );

    // Simulate an interrupted retry after MongoDB accepted the rows but before the completion marker.
    store
        .metadata
        .update_one(doc! {"_id":"sqlite-v1"}, doc! {"$set":{"complete":false}})
        .await
        .unwrap();
    let reopened = Store::open(&db, temp.path()).await.unwrap();
    assert_eq!(reopened.usage_count("peer", 0).await.unwrap(), 1);
    assert_eq!(fs::read(&path).unwrap(), bytes);
    fs::remove_file(&path).unwrap();
    let mongo_only = Store::open(&db, temp.path()).await.unwrap();
    let gateway = mongo_only.by_slug("peer", "deep").await.unwrap().unwrap();
    assert!(gateway.authenticate(bearer).is_some());
    assert_eq!(mongo_only.usage_count("peer", 0).await.unwrap(), 1);
    assert!(!path.exists());
    db.drop().await.unwrap();
}

#[tokio::test]
#[ignore = "requires a disposable MongoDB"]
async fn fallback_receives_requests_only_when_primaries_are_unavailable_or_full() {
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let (offline, offline_task) = listen(Router::new().route(
        "/v1/chat/completions",
        post(|| async { StatusCode::SERVICE_UNAVAILABLE }),
    ))
    .await;
    let (primary, primary_task) = listen(Router::new().route(
        "/v1/chat/completions",
        post({
            let (entered, release) = (entered.clone(), release.clone());
            move || async move {
                entered.notify_one();
                release.notified().await;
                Json(json!({"choices":[{"message":{"content":"primary"}}]}))
            }
        }),
    ))
    .await;
    let (fallback, fallback_task) = listen(Router::new().route(
        "/v1/chat/completions",
        post(|| async { Json(json!({"choices":[{"message":{"content":"fallback"}}]})) }),
    ))
    .await;
    let urls = [offline, primary, fallback].map(|base| format!("{base}/v1"));
    let db = test_database().await;
    let temp = tempfile::tempdir().unwrap();
    let owner = "b".repeat(24);
    let app = Arc::new(
        App::new(
            &db,
            temp.path(),
            Private {
                fixed: urls
                    .iter()
                    .map(|url| (url.clone(), String::new()))
                    .collect(),
                ..Private::default()
            },
            HashSet::from([owner.clone()]),
            None,
            String::new(),
        )
        .await
        .unwrap(),
    );
    let providers = ["offline", "primary", "fallback"];
    let record = app.store.save(&owner, None, json!({
        "name":"Routing fixture",
        "balance":"priority",
        "providers":providers.iter().enumerate().map(|(index, name)| json!({
            "id":name,"name":name,"url":urls[index],"priority":index+1,"fallback":index==2
        })).collect::<Vec<_>>(),
        "routes":providers.map(|provider| json!({
            "alias":"model","model":"physical","provider":provider,"slots":1,"performance":{}
        }))
    }), Some(&app.private)).await.unwrap();
    let key = app
        .store
        .issue(record, &json!({"name":"fixture","aliases":["model"]}), None)
        .await
        .unwrap();
    let (gateway, gateway_task) = listen(
        Site {
            app,
            namespace: "",
            origin: None,
            control: true,
            started: stamp(),
        }
        .router(),
    )
    .await;
    let client = Client::new();
    let request = || {
        client
            .post(format!(
                "{gateway}/named/routing-fixture/v1/chat/completions"
            ))
            .bearer_auth(&key)
            .json(&json!({"model":"model","messages":[{"role":"user","content":"test"}]}))
    };
    let first = tokio::spawn(request().send());
    tokio::time::timeout(Duration::from_secs(5), entered.notified())
        .await
        .unwrap();
    let response: Value = request()
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(response["choices"][0]["message"]["content"], "fallback");
    release.notify_one();
    let response: Value = first
        .await
        .unwrap()
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(response["choices"][0]["message"]["content"], "primary");

    for task in [offline_task, primary_task, fallback_task, gateway_task] {
        task.abort();
    }
    db.drop().await.unwrap();
}
