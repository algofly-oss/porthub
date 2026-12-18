//! Proof-of-possession for owner-initiated agent enrollment and control.
use crate::{
    error::{ApiError, ApiResult},
    input::ApiBody,
    App,
};
use axum::{
    extract::{FromRequest, Request},
    http::{HeaderMap, StatusCode, Uri},
};
use mongodb::bson::{doc, DateTime, Document};
use porthub_mesh::device_proof::{self, Verified};
use serde_json::Value;

fn denied() -> ApiError {
    ApiError::new(StatusCode::FORBIDDEN, "Device verification failed")
}
#[derive(Default)]
pub struct Proof(Option<Verified>, Option<String>);

pub const LEASE_MS: i64 = 120_000;

pub fn session_id(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(device_proof::SESSION)?
        .to_str()
        .ok()
        .filter(|id| id.len() == 64 && id.bytes().all(|v| v.is_ascii_hexdigit()))
}

pub fn check_session(machine: &Document, session: Option<&str>) -> ApiResult<()> {
    if machine
        .get_datetime("agent_session_until")
        .is_ok_and(|until| *until > DateTime::now())
        && machine.get_str("agent_session").ok() != session
    {
        return Err(ApiError::new(
            StatusCode::LOCKED,
            "Another agent session is active",
        ));
    }
    Ok(())
}

impl Proof {
    pub fn get(uri: &Uri, headers: &HeaderMap) -> Self {
        let context = device_proof::get_context(|name| headers.get(name).map(|v| v.as_bytes()));
        Self::parse("GET", uri, headers, &context)
    }
    fn parse(method: &str, uri: &Uri, headers: &HeaderMap, bytes: &[u8]) -> Self {
        let target = uri.path_and_query().map(|v| v.as_str()).unwrap_or("/");
        let session = session_id(headers);
        let target = device_proof::scoped_target(target, session);
        Self(
            headers
                .get(device_proof::HEADER)
                .and_then(|v| v.to_str().ok())
                .and_then(|value| {
                    device_proof::verify(
                        value,
                        method,
                        &target,
                        bytes,
                        DateTime::now().timestamp_millis() as u64 / 1000,
                    )
                }),
            session.map(str::to_owned),
        )
    }
    async fn consume(verified: &Verified, app: &App) -> ApiResult<()> {
        crate::enrollment_ticket::initialize(app).await?;
        let expires = DateTime::from_millis(
            DateTime::now().timestamp_millis() + ((2 * device_proof::WINDOW + 1) * 1000) as i64,
        );
        match app
            .collection("device_proofs")
            .insert_one(
                doc! {"_id":format!("{}:{}",verified.key,verified.nonce),"expires_at":expires},
            )
            .await
        {
            Ok(_) => Ok(()),
            Err(e) if crate::store::duplicate(&e) => Err(denied()),
            Err(e) => Err(e.into()),
        }
    }
    pub async fn check(&self, app: &App, machine: &Document) -> ApiResult<()> {
        self.verify_key(app, machine).await?;
        if machine.contains_key("device_key") {
            check_session(machine, self.1.as_deref())?;
        }
        Ok(())
    }

    async fn verify_key(&self, app: &App, machine: &Document) -> ApiResult<()> {
        if !machine.contains_key("device_key") {
            return Ok(());
        }
        let key = machine.get_str("device_key").map_err(|_| denied())?;
        if let Some(v) = self.0.as_ref().filter(|v| v.key == key) {
            return Self::consume(v, app).await;
        }
        let id = machine.get("_id");
        let result = app
            .collection("machines")
            .update_one(
                doc! {"_id":id,"device_key":key,"device_rejected_at":{"$exists":false}},
                doc! {"$set":{"device_rejected_at":DateTime::now()}},
            )
            .await?;
        if result.modified_count == 1 {
            tracing::warn!(machine=?id,"Rejected agent device proof");
        }
        Err(denied())
    }
    pub async fn private(&self, app: &App, peer: &Document) -> ApiResult<()> {
        if peer.contains_key("virtual_parent") {
            return Ok(());
        }
        if let Some(id) = peer.get("machine_id") {
            if let Some(machine) = app
                .collection("machines")
                .find_one(doc! {"_id":id})
                .projection(doc! {"device_key":1,"agent_session":1,"agent_session_until":1})
                .await?
            {
                self.check(app, &machine).await?;
            }
        }
        Ok(())
    }
    pub async fn enroll(
        &self,
        app: &App,
        machine: &mut Document,
        owner_ticket: bool,
        headers: &HeaderMap,
    ) -> ApiResult<()> {
        let pending = machine.get_str("device_key") == Ok("pending");
        if !pending && machine.contains_key("device_key") {
            return self.verify_key(app, machine).await;
        }
        if !pending && (!owner_ticket || !headers.contains_key(device_proof::HEADER)) {
            return Ok(());
        }
        let v = self
            .0
            .as_ref()
            .filter(|_| owner_ticket)
            .ok_or_else(denied)?;
        Self::consume(v, app).await?;
        let expected = if pending {
            mongodb::bson::Bson::String("pending".into())
        } else {
            doc! {"$exists":false}.into()
        };
        let secret = crate::domain::private_enrollment::token()?;
        let set = doc! {"device_key":&v.key,"has_registered":true,"device_bound_at":DateTime::now(),"tunnel_secret":secret};
        let unset = doc! {"device_rejected_at":"","agent_session":"","agent_session_until":""};
        let filter = doc! {
            "_id": machine.get("_id"),
            "token": machine.get("token"),
            "device_key": expected,
            "enabled": {"$ne": false},
            "deletion_pending": {"$ne": true},
        };
        let result = app
            .collection("machines")
            .update_one(filter, doc! {"$set": &set, "$unset": &unset})
            .await?;
        if result.matched_count != 1 {
            return Err(denied());
        }
        if let Err(error) = crate::generated::rebuild(app).await {
            app.collection("machines")
                .update_one(
                    doc! {"_id":machine.get("_id"),"device_key":&v.key},
                    crate::domain::machines::recovery(machine, &set, &unset),
                )
                .await?;
            crate::generated::rebuild(app).await?;
            return Err(error);
        }
        machine.extend(set);
        let id = crate::store::id(machine.get("_id"));
        app.realtime.disconnect_machine(&id);
        app.notify_config(&id).await;
        Ok(())
    }
}
pub struct DeviceBody(pub Value, pub Proof);
impl<S: Send + Sync> FromRequest<S> for DeviceBody {
    type Rejection = ApiError;
    async fn from_request(request: Request, state: &S) -> ApiResult<Self> {
        let method = request.method().clone();
        let uri = request.uri().clone();
        let headers = request.headers().clone();
        let bytes = ApiBody::bytes(request, state).await?;
        let proof = Proof::parse(method.as_str(), &uri, &headers, &bytes);
        Ok(Self(ApiBody::decode(&bytes)?.0, proof))
    }
}

pub struct DeviceJson<T>(pub T, pub Proof);
impl<S: Send + Sync, T: serde::de::DeserializeOwned> FromRequest<S> for DeviceJson<T> {
    type Rejection = ApiError;
    async fn from_request(request: Request, state: &S) -> ApiResult<Self> {
        let DeviceBody(raw, proof) = DeviceBody::from_request(request, state).await?;
        let data = serde_json::from_value(raw).map_err(|_| {
            ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "Invalid agent request")
        })?;
        Ok(Self(data, proof))
    }
}
