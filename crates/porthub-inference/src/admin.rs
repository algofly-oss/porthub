use std::collections::{BTreeMap, HashMap};

use axum::{
    body::to_bytes,
    extract::{Path, Request, State},
    http::{header, HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use futures_util::future::join_all;
use mongodb::bson::doc;
use serde_json::{json, Value};

use crate::{
    config::STYLES,
    store::{stamp, GatewayRecord, Store},
    Error, Result, Site, MAX_BODY,
};

pub async fn disclose(
    State(site): State<Site>,
    Path((gid, kind, id)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> Result<Response> {
    let owner = site.owner(&headers)?;
    let store = &site.app.store;
    let record = store.gateway(&gid, Some(&owner)).await?;
    secret(store, &record, &kind, &id)
}

fn secret(store: &Store, record: &GatewayRecord, kind: &str, id: &str) -> Result<Response> {
    let key = store.secret(record, kind, id)?.ok_or_else(|| {
        Error(
            StatusCode::NOT_FOUND,
            "No saved key is available to reveal".into(),
        )
    })?;
    Ok((
        [(header::CACHE_CONTROL, "private, no-store")],
        Json(json!({"key":key})),
    )
        .into_response())
}

pub async fn manage(
    State(site): State<Site>,
    Path(path): Path<String>,
    request: Request,
) -> Result<Response> {
    let owner = site.owner(request.headers())?;
    let (parts, body) = request.into_parts();
    let method = parts.method;
    let query: HashMap<String, String> =
        url::form_urlencoded::parse(parts.uri.query().unwrap_or("").as_bytes())
            .into_owned()
            .collect();
    let path: Vec<_> = path.split('/').collect();
    let body = if method == Method::POST || method == Method::PUT {
        let bytes = to_bytes(body, MAX_BODY)
            .await
            .map_err(|_| Error::bad("Invalid request body"))?;
        if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).map_err(|_| Error::bad("Invalid JSON"))?
        }
    } else {
        Value::Null
    };
    if let (&Method::GET, ["gateways", gid, "health"]) = (&method, path.as_slice()) {
        let gateway = site.app.store.gateway(gid, Some(&owner)).await?.config;
        let values = join_all(gateway.providers.iter().map(|provider| async {
            let mut status = 503;
            let mut models = Vec::new();
            if let Ok((client, key)) = site.app.upstream(gid, provider).await {
                let mut request = client
                    .get(format!("{}/models", provider.url))
                    .timeout(std::time::Duration::from_secs(8));
                if let Some(key) = key {
                    request = request.bearer_auth(key);
                }
                if let Ok(response) = request.send().await {
                    status = response.status().as_u16();
                    if status == 200 {
                        match crate::inference::limited_json(response, 2 * 1024 * 1024).await {
                            Ok(value) => {
                                models.extend(
                                    value["data"]
                                        .as_array()
                                        .into_iter()
                                        .flatten()
                                        .filter_map(|model| model["id"].as_str().map(str::to_owned))
                                        .take(250),
                                );
                            }
                            Err(_) => status = 503,
                        }
                    }
                }
            }
            site.app
                .runtime
                .lock()
                .unwrap()
                .health
                .insert((gid.to_string(), provider.url.clone()), status);
            json!({"id":provider.id,"name":provider.name,"status":status,"models":models})
        }))
        .await;
        return Ok(Json(values).into_response());
    }

    let store = &site.app.store;
    let private = site
        .app
        .owners
        .contains(&owner)
        .then_some(&site.app.private);
    let result = match (&method, path.as_slice()) {
        (&Method::GET, ["traffic"]) => {
            let gateways = store.ids(&owner).await?;
            let runtime = site.app.runtime.lock().unwrap();
            let end = stamp() - 1;
            let samples: BTreeMap<_, _> = gateways
                .into_iter()
                .map(|gid| {
                    let buckets: Vec<_> = runtime
                        .traffic
                        .get(&gid)
                        .into_iter()
                        .flatten()
                        .filter(|bucket| end - 30 < bucket.stamp && bucket.stamp <= end)
                        .collect();
                    (gid, buckets)
                })
                .collect();
            json!({"end":end,"start":site.started,"gateways":samples})
        }
        (&Method::GET, ["gateways"]) => {
            seed(&site, &owner).await?;
            let records = store.list(&owner).await?;
            let groups = store.group_list(&owner, &records).await?;
            let gateways = join_all(records.iter().map(|gateway| describe(&site, gateway)))
                .await
                .into_iter()
                .collect::<Result<Vec<_>>>()?;
            let endpoints: Vec<_> = private
                .into_iter()
                .flat_map(|private| private.fixed.keys())
                .collect();
            json!({"gateways":gateways,"groups":groups,"private_base":site.app.private_base,
                "public_origin":site.origin,"styles":*STYLES,"private_providers":endpoints})
        }
        (&Method::POST, ["gateways"]) => {
            let gateway = store.save(&owner, None, body, private).await?;
            return Ok(
                (StatusCode::CREATED, Json(describe(&site, &gateway).await?)).into_response(),
            );
        }
        (&Method::PUT, ["gateways", gid]) => {
            let gateway = store.save(&owner, Some(gid), body, private).await?;
            describe(&site, &gateway).await?
        }
        (&Method::DELETE, ["gateways", gid]) => {
            store.delete(&owner, gid).await?;
            let mut runtime = site.app.runtime.lock().unwrap();
            runtime.traffic.remove(*gid);
            runtime.health.retain(|(gateway, _), _| gateway != *gid);
            json!({"deleted":true})
        }
        (&Method::GET, ["gateways", gid, "usage"]) => {
            let record = store.gateway(gid, Some(&owner)).await?;
            let mut report = store.usage_report(gid, &query).await?;
            let runtime = site.app.runtime.lock().unwrap();
            let active: usize = record
                .keys
                .iter()
                .filter_map(|key| runtime.active.get(&key.id))
                .sum();
            report["active"] = json!(active);
            report
        }
        (&Method::POST, ["gateways", gid, "keys", key, "copy"]) => {
            let record = store.gateway(gid, Some(&owner)).await?;
            return secret(store, &record, "keys", key);
        }
        (&Method::POST, ["gateways", gid, "keys"]) => {
            let record = store.gateway(gid, Some(&owner)).await?;
            let key = store.issue(record, &body, None).await?;
            return Ok((StatusCode::CREATED, Json(json!({"key":key}))).into_response());
        }
        (&Method::POST, ["gateways", gid, "keys", kid]) => {
            let record = store.gateway(gid, Some(&owner)).await?;
            let old = record
                .keys
                .iter()
                .find(|entry| entry.id == *kid && entry.revoked.is_none())
                .ok_or_else(Error::missing)?
                .describe();
            json!({"key":store.issue(record,&old,Some(kid)).await?})
        }
        (&Method::DELETE, ["gateways", gid, "keys", kid]) => {
            let record = store.gateway(gid, Some(&owner)).await?;
            store.revoke(record, kid).await?;
            json!({"revoked":true})
        }
        (&Method::DELETE, ["gateways", gid, "keys", kid, "record"]) => {
            let record = store.gateway(gid, Some(&owner)).await?;
            store.delete_key(record, kid).await?;
            json!({"deleted":true})
        }
        (&Method::POST, ["groups"]) => {
            let name = body["name"].as_str().unwrap_or_default();
            return Ok((
                StatusCode::CREATED,
                Json(store.save_group(&owner, None, name).await?),
            )
                .into_response());
        }
        (&Method::PUT, ["groups", gid]) => {
            store
                .save_group(&owner, Some(gid), body["name"].as_str().unwrap_or_default())
                .await?
        }
        (&Method::DELETE, ["groups", gid]) => {
            store.delete_group(&owner, gid).await?;
            json!({"saved":true})
        }
        (&Method::PUT | &Method::DELETE, ["groups", gid, "members", member]) => {
            store
                .group_member(&owner, gid, member, method == Method::PUT)
                .await?;
            json!({"saved":true})
        }
        _ => return Err(Error::missing()),
    };
    Ok(Json(result).into_response())
}

async fn seed(site: &Site, owner: &str) -> Result<()> {
    let Some(url) = site
        .app
        .deep_url
        .as_ref()
        .filter(|_| site.app.owners.contains(owner))
    else {
        return Ok(());
    };
    let _guard = site.app.seed.lock().await;
    let store = &site.app.store;
    let filter = doc! {"_id":format!("seed:{owner}")};
    if store.metadata.find_one(filter.clone()).await?.is_some() {
        return Ok(());
    }
    if store
        .gateways
        .count_documents(doc! {"owner":owner,"config.name":"Deep inference"})
        .limit(1)
        .await?
        == 0
    {
        store.save(owner,None,json!({"name":"Deep inference","public":false,
            "providers":[{"id":"deep","name":"Deep router","url":url}],
            "routes":[{"alias":"qwen4-35b-a3b-heretic-1m","model":"qwen4-35b-a3b-heretic-1m","provider":"deep",
                "local_only":true,"context":1048576,"slots":3,"images":true,"tools":true}]}),Some(&site.app.private)).await?;
    }
    store
        .metadata
        .update_one(filter, doc! {"$set":{"owner":owner}})
        .upsert(true)
        .await?;
    Ok(())
}

async fn describe(site: &Site, record: &GatewayRecord) -> Result<Value> {
    let gid = &record.id;
    let gateway = &record.config;
    let mut value = serde_json::to_value(gateway)?;
    let requests = site.app.store.usage_count(gid, stamp() - 86400).await?;
    let runtime = site.app.runtime.lock().unwrap();
    for (p, output) in gateway
        .providers
        .iter()
        .zip(value["providers"].as_array_mut().unwrap())
    {
        let revealable = record
            .credentials
            .iter()
            .any(|credential| credential.provider == p.id);
        output["revealable"] = json!(revealable);
        output["authenticated"] =
            json!(revealable || (p.local && site.app.private.credential_file(&p.url).is_some()));
        output["health"] = json!(runtime.health.get(&(gid.clone(), p.url.clone())));
        output["upstream_style"] = json!(site.app.deep_url.as_deref() == Some(&p.url));
    }
    value["id"] = json!(gid);
    value["revision"] = json!(record.revision);
    value["slug"] = json!(record.slug);
    value["keys"] = json!(record.keys());
    value["prompt"] = json!(gateway.prompt());
    value["requests_24h"] = json!(requests);
    Ok(value)
}
