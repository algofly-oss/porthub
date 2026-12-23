use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
    time::Duration,
};

use axum::{
    body::{to_bytes, Body, Bytes},
    extract::{Path, Request, State},
    http::{header, Method, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde_json::{json, Value};
use tokio::time::Instant;

use crate::{
    config::{attach_prompt, Balance, Gateway, Provider, Route},
    scheduler::{prefixes, Candidate, Reservation, Routing},
    store::{digest, id, site_of, stamp, Credential, Usage},
    App, Error, Result, Site, MAX_BODY,
};

const KEEPALIVE: Duration = Duration::from_secs(15);

pub async fn invoke(
    State(site): State<Site>,
    Path((ingress, name, operation)): Path<(String, String, String)>,
    request: Request,
) -> Result<Response> {
    if (site.control && !matches!(ingress.as_str(), "named" | "public"))
        || (!site.control && ingress != "g")
    {
        return Err(Error::missing());
    }
    let invalid_key = || {
        Error(
            StatusCode::UNAUTHORIZED,
            "Invalid or expired gateway API key".into(),
        )
    };
    let store = &site.app.store;
    let record = if ingress == "named" {
        store
            .by_slug(site.namespace, &name)
            .await?
            .ok_or_else(unavailable_address)?
    } else {
        store.gateway(&name, None).await?
    };
    if site.control && (!record.config.public || site_of(&record.owner) != site.namespace) {
        return Err(unavailable_address());
    }
    let secret = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .filter(|value| value.len() < 200 && value.starts_with("Bearer phg_"))
        .ok_or_else(invalid_key)?;
    let key = record.authenticate(&secret[7..]).ok_or_else(invalid_key)?;
    let (gid, gateway, revision) = (record.id, record.config, record.revision);

    let providers: HashMap<_, _> = gateway
        .providers
        .iter()
        .map(|p| (p.id.as_str(), p))
        .collect();
    let scoped: Vec<_> = gateway
        .routes
        .iter()
        .filter(|r| {
            key.scope.aliases.contains(&r.alias)
                && (!key.scope.local_only || providers[r.provider.as_str()].local)
        })
        .collect();
    if operation == "models" && request.method() == Method::GET {
        let mut aliases = BTreeMap::<&str, (u64, bool)>::new();
        for route in scoped
            .iter()
            .filter(|r| providers[r.provider.as_str()].enabled)
        {
            let model = aliases.entry(&route.alias).or_default();
            model.0 = model.0.max(route.context);
            model.1 |= route.images;
        }
        let models: Vec<_> = aliases.into_iter().map(|(alias, (context, images))| json!({
            "id":alias,"object":"model","owned_by":"porthub","max_model_len":context,
            "architecture":{"input_modalities":if images { vec!["text","image"] } else { vec!["text"] },"output_modalities":["text"]}
        })).collect();
        let response = json!({"object":"list","data":models});
        site.app.traffic(&gid, 0, response.to_string().len());
        return Ok(Json(response).into_response());
    }
    if operation != "chat/completions" || request.method() != Method::POST {
        return Err(Error(
            StatusCode::NOT_FOUND,
            "Unknown inference endpoint".into(),
        ));
    }

    let bytes = to_bytes(request.into_body(), MAX_BODY)
        .await
        .map_err(|_| Error::bad("Invalid request body"))?;
    site.app.traffic(&gid, bytes.len(), 0);
    let mut body: Value = serde_json::from_slice(&bytes).map_err(|_| Error::bad("Invalid JSON"))?;
    if !body["messages"]
        .as_array()
        .is_some_and(|messages| !messages.is_empty() && messages.iter().all(Value::is_object))
    {
        return Err(Error::bad("Chat messages are required"));
    }
    let alias = body["model"].as_str().unwrap_or_default().to_string();
    let alias_routes: Vec<_> = scoped
        .into_iter()
        .filter(|route| route.alias == alias)
        .collect();
    let largest = alias_routes
        .iter()
        .map(|route| route.context)
        .max()
        .ok_or_else(|| {
            Error(
                StatusCode::FORBIDDEN,
                "Model unavailable for this key".into(),
            )
        })?;
    let enabled: Vec<_> = alias_routes
        .into_iter()
        .filter(|r| providers[r.provider.as_str()].enabled)
        .collect();
    if enabled.is_empty() {
        return Err(Error(
            StatusCode::SERVICE_UNAVAILABLE,
            "All providers for this model are disabled".into(),
        ));
    }
    let prompt = gateway.prompt();
    attach_prompt(&mut body, &prompt)?;
    let image = body["messages"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|message| message["content"].as_array().into_iter().flatten())
        .any(|part| matches!(part["type"].as_str(), Some("image_url" | "input_image")));
    let schema = body["response_format"]["type"] == "json_schema";
    let max_output = body
        .get("max_completion_tokens")
        .or_else(|| body.get("max_tokens"))
        .map(|value| {
            value
                .as_u64()
                .ok_or_else(|| Error::bad("Invalid output token limit"))
        })
        .transpose()?;
    let reserve = max_output.unwrap_or(0);
    let text_bytes = body.to_string().len();
    let tools = body["tools"]
        .as_array()
        .is_some_and(|tools| !tools.is_empty());
    let candidates: Vec<_> = enabled
        .into_iter()
        .filter(|route| {
            (route.images || !image)
                && (route.schema || !schema)
                && (route.tools || !tools)
                && reserve < route.context
                && (route.context == largest
                    || (text_bytes as u64)
                        .saturating_add(if reserve == 0 { 16384 } else { reserve })
                        .saturating_add(4096)
                        <= route.context)
        })
        .map(|route| (route.clone(), providers[route.provider.as_str()].clone()))
        .collect();
    if candidates.is_empty() {
        return Err(Error::bad(
            "No enabled target supports the requested capabilities or context",
        ));
    }
    let streaming = body["stream"].as_bool().unwrap_or(false);
    let expected = match body["reasoning_effort"].as_str() {
        Some("off") => 384,
        Some("low") => 640,
        Some("xhigh") => 1536,
        _ => 1024,
    };
    let prefix_affinity = prefixes(&body, &gid, &key.id, revision);
    let mut meter = Meter::new(
        site.app,
        gid,
        key,
        alias,
        &gateway,
        &prompt,
        prefix_affinity,
    )?;
    if !streaming {
        let response = connect(
            &mut meter,
            candidates,
            gateway.balance,
            body,
            text_bytes,
            max_output.unwrap_or(16384).min(expected),
        )
        .await?;
        let mut value = limited_json(response, MAX_BODY).await.inspect_err(|_| {
            meter.status = 502;
        })?;
        value["model"] = json!(meter.alias);
        meter.usage = value["usage"].clone();
        meter.success = true;
        meter.status = 200;
        meter.persist().await;
        meter.app.traffic(&meter.gid, 0, value.to_string().len());
        return Ok(Json(value).into_response());
    }
    let future = Box::pin(async move {
        let result = connect(
            &mut meter,
            candidates,
            gateway.balance,
            body,
            text_bytes,
            max_output.unwrap_or(16384).min(expected),
        )
        .await;
        (result, meter)
    });
    let mut future = future;
    tokio::select! {
        (response, meter) = &mut future => {
            let response = response?;
            let ready = async { (Ok(response), meter) };
            Ok(sse(ready, false))
        }
        _ = tokio::time::sleep(KEEPALIVE) => Ok(sse(future, true)),
    }
}

fn unavailable_address() -> Error {
    Error(
        StatusCode::NOT_FOUND,
        "Gateway unavailable on this address".into(),
    )
}

async fn connect(
    meter: &mut Meter,
    mut routes: Vec<(Route, Provider)>,
    balance: Balance,
    body: Value,
    text_bytes: usize,
    output: u64,
) -> Result<reqwest::Response> {
    let strict_capacity = !matches!(balance, Balance::Performance)
        || routes.iter().any(|(_, provider)| provider.fallback);
    while !routes.is_empty() {
        let candidate = routes
            .iter()
            .map(|(route, provider)| Candidate { route, provider })
            .collect::<Vec<_>>();
        let reservation = meter.app.runtime.lock().unwrap().scheduler.reserve(
            &Routing {
                gateway: &meter.gid,
                alias: &meter.alias,
                balance,
                strict_capacity,
            },
            &candidate,
            (text_bytes / 4).max(1),
            output,
            &meter.prefixes,
        );
        let Some(reservation) = reservation else {
            break;
        };
        let (route, provider) = routes.remove(reservation.index);
        meter.provider = provider.id.clone();
        meter.reason = reservation.reason;
        meter.reservation = Some(reservation);
        meter.prices = route.input_price.zip(route.output_price);
        let (client, key) = match meter.app.upstream(&meter.gid, &provider).await {
            Ok(connection) => connection,
            Err(error) => {
                meter.status = error.0.as_u16();
                if strict_capacity && error.0 == StatusCode::BAD_GATEWAY {
                    meter.finish_worker(true);
                    continue;
                }
                return Err(error);
            }
        };
        let mut payload = body.clone();
        payload["model"] = json!(route.model);
        let streaming = payload["stream"].as_bool().unwrap_or(false);
        if streaming && payload.get("stream_options").is_none() {
            payload["stream_options"] = json!({"include_usage":true});
        }
        let mut request = client
            .post(format!("{}/chat/completions", provider.url))
            .json(&payload);
        if let Some(key) = key {
            request = request.bearer_auth(key);
        }
        let response = match request.send().await {
            Ok(response) => response,
            Err(error)
                if error.is_connect()
                    || (strict_capacity
                        && provider.local
                        && error.is_request()
                        && !error.is_timeout()) =>
            {
                meter.finish_worker(true);
                meter.reason = "Provider connection failed before response";
                continue;
            }
            Err(_) => {
                meter.status = 502;
                return Err(Error::upstream("Upstream stream or response interrupted"));
            }
        };
        let status = response.status();
        if strict_capacity
            && matches!(
                status,
                StatusCode::TOO_MANY_REQUESTS
                    | StatusCode::BAD_GATEWAY
                    | StatusCode::SERVICE_UNAVAILABLE
                    | StatusCode::GATEWAY_TIMEOUT
            )
        {
            meter.finish_worker(true);
            continue;
        }
        if status != StatusCode::OK {
            let status = if status.is_server_error() || status.is_client_error() {
                status
            } else {
                StatusCode::BAD_GATEWAY
            };
            meter.status = status.as_u16();
            return Err(Error(
                status,
                if status.is_client_error() {
                    "Inference provider rejected the request"
                } else {
                    "Inference provider unavailable"
                }
                .into(),
            ));
        }
        if streaming
            && !response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| value.contains("text/event-stream"))
        {
            meter.status = 502;
            return Err(Error::upstream("Provider did not return an event stream"));
        }
        return Ok(response);
    }
    meter.status = 503;
    meter.reason = "All eligible providers are busy or unavailable";
    Err(Error(StatusCode::SERVICE_UNAVAILABLE, meter.reason.into()))
}

fn sse(
    upstream: impl std::future::Future<Output = (Result<reqwest::Response>, Meter)> + Send + 'static,
    committed: bool,
) -> Response {
    let stream = async_stream::stream! {
        if committed {
            yield Ok::<_, std::io::Error>(Bytes::from_static(b": keep-alive\n\n"));
        }
        tokio::pin!(upstream);
        let (response, mut meter) = loop {
            tokio::select! {
                result = &mut upstream => break result,
                _ = tokio::time::sleep(KEEPALIVE) => yield Ok(Bytes::from_static(b": keep-alive\n\n")),
            }
        };
        let mut response = match response {
            Ok(response) => response,
            Err(error) => {
                yield Ok(Bytes::from(format!("data: {}\n\n",json!({"error":{"message":error.1,"code":error.0.as_u16()}}))));
                return;
            }
        };
        let mut buffer = Vec::new();
        let mut done = false;
        loop {
            let chunk = tokio::select! {
                result = response.chunk() => result,
                _ = tokio::time::sleep(KEEPALIVE) => {
                    meter.app.traffic(&meter.gid, 0, 14);
                    yield Ok(Bytes::from_static(b": keep-alive\n\n"));
                    continue;
                }
            };
            let chunk = match chunk {
                Ok(Some(chunk)) => chunk,
                Ok(None) => break,
                Err(_) => { meter.status = 502; yield Err(std::io::Error::other("Upstream stream interrupted")); return; }
            };
            buffer.extend_from_slice(&chunk);
            let mut consumed = 0;
            let mut output = Vec::with_capacity(chunk.len());
            for line in buffer.split_inclusive(|byte| *byte == b'\n') {
                if !line.ends_with(b"\n") { break; }
                consumed += line.len();
                if let Some(value) = line.strip_prefix(b"data:") {
                    let value = value.trim_ascii();
                    if value == b"[DONE]" {
                        done = true;
                    } else if !value.is_empty() {
                        let mut value: Value = match serde_json::from_slice::<Value>(value) {
                            Ok(value) if value.is_object() => value,
                            _ => { meter.status = 502; yield Err(std::io::Error::other("Invalid upstream event")); return; }
                        };
                        if !value["error"].is_null() {
                            meter.status = 502;
                            yield Ok(Bytes::from_static(b"data: {\"error\":{\"message\":\"Upstream stream failed\"}}\n\n"));
                            yield Err(std::io::Error::other("Upstream stream failed"));
                            return;
                        }
                        meter.token_event(&value);
                        value["model"] = json!(meter.alias);
                        output.extend_from_slice(b"data: ");
                        serde_json::to_writer(&mut output, &value).expect("in-memory SSE buffer");
                        output.push(b'\n');
                        continue;
                    }
                }
                output.extend_from_slice(line);
            }
            if !output.is_empty() {
                meter.app.traffic(&meter.gid, 0, output.len());
                yield Ok(Bytes::from(output));
            }
            buffer.drain(..consumed);
            if buffer.len() > MAX_BODY {
                meter.status = 502;
                yield Err(std::io::Error::other("Upstream event exceeded the size limit"));
                return;
            }
        }
        if done {
            meter.status = 200;
            meter.success = true;
            meter.persist().await;
        } else {
            meter.status = 502;
            yield Err(std::io::Error::other("Upstream stream ended without a completion marker"));
        }
    };
    (
        [
            (header::CONTENT_TYPE.as_str(), "text/event-stream"),
            ("x-accel-buffering", "no"),
        ],
        Body::from_stream(stream),
    )
        .into_response()
}

pub async fn limited_json(mut response: reqwest::Response, limit: usize) -> Result<Value> {
    let mut buffer = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| Error::upstream("Upstream response interrupted"))?
    {
        if buffer.len() + chunk.len() > limit {
            return Err(Error::upstream("Upstream response exceeded the size limit"));
        }
        buffer.extend_from_slice(&chunk);
    }
    let value: Value = serde_json::from_slice(&buffer)
        .map_err(|_| Error::upstream("Invalid upstream response"))?;
    if !value.is_object() {
        return Err(Error::upstream("Invalid upstream response"));
    }
    Ok(value)
}

struct Meter {
    app: Arc<App>,
    gid: String,
    key: String,
    alias: String,
    provider: String,
    reason: &'static str,
    started: Instant,
    first: Option<Instant>,
    last: Option<Instant>,
    prefixes: Vec<([u8; 32], usize)>,
    reservation: Option<Reservation>,
    usage: Value,
    status: u16,
    success: bool,
    style: String,
    skills: String,
    prompt_bytes: usize,
    prices: Option<(f64, f64)>,
    recorded: bool,
}

impl Meter {
    fn new(
        app: Arc<App>,
        gid: String,
        key: Credential,
        alias: String,
        gateway: &Gateway,
        prompt: &str,
        prefixes: Vec<([u8; 32], usize)>,
    ) -> Result<Self> {
        let started = Instant::now();
        {
            let mut runtime = app.runtime.lock().unwrap();
            if runtime.active.get(&key.id).copied().unwrap_or(0) >= key.scope.concurrency {
                return Err(Error(
                    StatusCode::TOO_MANY_REQUESTS,
                    "API key request limit reached".into(),
                ));
            }
            let recent = runtime.recent.entry(key.id.clone()).or_default();
            while recent
                .front()
                .is_some_and(|when| started.duration_since(*when) >= Duration::from_secs(60))
            {
                recent.pop_front();
            }
            if recent.len() >= key.scope.rpm {
                return Err(Error(
                    StatusCode::TOO_MANY_REQUESTS,
                    "API key request limit reached".into(),
                ));
            }
            recent.push_back(started);
            *runtime.active.entry(key.id.clone()).or_default() += 1;
        }
        let skills: Vec<_> = gateway
            .skills
            .iter()
            .filter(|skill| skill.enabled)
            .map(|skill| format!("{}@{}", skill.name, &digest(&skill.text)[..8]))
            .collect();
        Ok(Self {
            app,
            gid,
            key: key.id,
            alias,
            provider: String::new(),
            reason: "All eligible targets busy or cooling down",
            started,
            first: None,
            last: None,
            prefixes,
            reservation: None,
            usage: Value::Null,
            status: 499,
            success: false,
            style: if gateway.ultracave {
                gateway.style.clone()
            } else {
                "off".into()
            },
            skills: json!(skills).to_string(),
            prompt_bytes: prompt.len(),
            prices: None,
            recorded: false,
        })
    }

    fn token_event(&mut self, value: &Value) {
        if value["usage"].is_object() {
            self.usage = value["usage"].clone();
        }
        if value["choices"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|choice| {
                let delta = &choice["delta"];
                ["content", "reasoning_content", "reasoning", "tool_calls"]
                    .into_iter()
                    .any(|field| match &delta[field] {
                        Value::String(s) => !s.is_empty(),
                        Value::Array(a) => !a.is_empty(),
                        _ => false,
                    })
            })
        {
            let now = Instant::now();
            self.first.get_or_insert(now);
            self.last = Some(now);
        }
    }

    fn finish_worker(&mut self, unavailable: bool) {
        if let Some(reservation) = self.reservation.take() {
            let rate = self.first.zip(self.last).and_then(|(first, last)| {
                let duration = last.duration_since(first).as_secs_f64();
                self.usage["completion_tokens"]
                    .as_u64()
                    .filter(|tokens| *tokens >= 64 && duration > 0.0)
                    .map(|tokens| (tokens - 1) as f64 / duration)
            });
            self.app.runtime.lock().unwrap().scheduler.finish(
                reservation,
                &self.prefixes,
                self.success,
                unavailable,
                rate,
            );
        }
    }
}

impl Meter {
    fn usage_record(&self) -> Usage {
        let input = self.usage["prompt_tokens"].as_i64();
        let output = self.usage["completion_tokens"].as_i64();
        let cached = self.usage["prompt_tokens_details"]["cached_tokens"].as_i64();
        let cost = self
            .prices
            .filter(|_| self.usage.is_object())
            .map(|(a, b)| {
                (a * input.unwrap_or_default() as f64 + b * output.unwrap_or_default() as f64) / 1e6
            });
        Usage {
            sequence: mongodb::bson::oid::ObjectId::new(),
            id: id(),
            gateway: self.gid.clone(),
            stamp: stamp(),
            recorded: mongodb::bson::DateTime::now(),
            key_id: Some(self.key.clone()),
            alias: Some(self.alias.clone()),
            provider: Some(self.provider.clone()),
            status: Some(i32::from(self.status)),
            ms: Some(self.started.elapsed().as_millis() as i64),
            ttft: self
                .first
                .map(|first| first.duration_since(self.started).as_millis() as i64),
            input,
            output,
            cached,
            style: Some(self.style.clone()),
            skills: Some(self.skills.clone()),
            injected_bytes: Some(self.prompt_bytes as i64),
            reason: Some(self.reason.into()),
            cost,
        }
    }

    async fn persist(&mut self) {
        self.finish_worker(false);
        if let Err(error) = self.app.store.record_usage(self.usage_record()).await {
            tracing::warn!(?error, "Could not record inference usage");
        }
        self.recorded = true;
    }
}

impl Drop for Meter {
    fn drop(&mut self) {
        self.finish_worker(false);
        {
            let mut runtime = self.app.runtime.lock().unwrap();
            if let Some(active) = runtime.active.get_mut(&self.key) {
                *active -= 1;
                if *active == 0 {
                    runtime.active.remove(&self.key);
                }
            }
        }
        if !self.recorded
            && self
                .app
                .interrupted_usage
                .try_send(self.usage_record())
                .is_err()
        {
            tracing::warn!("Inference usage queue unavailable");
        }
    }
}
