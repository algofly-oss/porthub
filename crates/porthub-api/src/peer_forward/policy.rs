use crate::{
    domain::{machine_client, private_names, private_policy},
    error::{ApiError, ApiResult},
    store, App,
};
use axum::http::StatusCode;
use futures_util::TryStreamExt;
use mongodb::bson::{doc, oid::ObjectId, Document};
use porthub_mesh::peer_forward::Request;

pub(super) struct Permit {
    pub source: ObjectId,
    pub target: ObjectId,
    pub owner: ObjectId,
    target_token: String,
    request: Request,
}
fn denied() -> ApiError {
    ApiError::new(
        StatusCode::FORBIDDEN,
        "Private access rules do not allow this forward",
    )
}
impl Permit {
    pub async fn check(&self, app: &App, token: &str) -> ApiResult<()> {
        let source = machine_client::authenticate(app, &self.source.to_hex(), token).await?;
        let target =
            machine_client::authenticate(app, &self.target.to_hex(), &self.target_token).await?;
        if source.get_object_id("user_id").ok() != Some(self.owner)
            || target.get_object_id("user_id").ok() != Some(self.owner)
        {
            return Err(denied());
        }
        for id in [self.source, self.target] {
            if app.collection("private_peers").find_one(doc!{"workspace_id":self.owner,"owner_id":self.owner,"machine_id":id,"enabled":true}).await?.is_none() {return Err(denied());}
        }
        let books: Vec<Document> = app
            .collection("access_rulebooks")
            .find(doc! {"user_id":self.owner})
            .await?
            .try_collect()
            .await?;
        let groups: Vec<Document> = app
            .collection("machine_groups")
            .find(doc! {"user_id":self.owner})
            .await?
            .try_collect()
            .await?;
        let books = books.iter().map(store::document).collect::<Vec<_>>();
        let groups = groups
            .iter()
            .map(|g| (store::id(g.get("_id")), store::document(g)))
            .collect();
        let source = store::document(&source);
        let target = store::document(&target);
        if !private_policy::evaluate(
            &source,
            &target,
            "tcp",
            self.request.address.port().into(),
            &books,
            &groups,
        )
        .allowed
        {
            return Err(denied());
        }
        if self.request.listen_on_peer
            && !private_policy::evaluate(
                &target,
                &source,
                "tcp",
                self.request.local_port.into(),
                &books,
                &groups,
            )
            .allowed
        {
            return Err(denied());
        }
        Ok(())
    }
}
pub(super) async fn resolve(app: &App, source: &Document, request: &Request) -> ApiResult<Permit> {
    let owner = source.get_object_id("user_id").map_err(|_| denied())?;
    let source_id = source.get_object_id("_id").map_err(|_| denied())?;
    let machines:Vec<Document> = app.collection("machines").find(doc!{"user_id":owner,"enabled":{"$ne":false},"deletion_pending":{"$ne":true},"kind":{"$ne":"virtual_host"}}).await?.try_collect().await?;
    let peers: Vec<Document> = app
        .collection("private_peers")
        .find(doc! {"workspace_id":owner,"owner_id":owner,"enabled":true})
        .await?
        .try_collect()
        .await?;
    let names = private_names::assign(&machines, &peers);
    let network = app
        .collection("private_networks")
        .find_one(doc! {"_id":owner.to_hex()})
        .await?;
    let suffix = network
        .as_ref()
        .and_then(|n| n.get_str("dns_suffix").ok())
        .unwrap_or("phub");
    let query = request.peer.to_ascii_lowercase();
    let query = query.trim_end_matches('.');
    let mut matches = machines.iter().filter(|m| {
        let id = store::id(m.get("_id"));
        if query == id || query == store::string(m, "name").to_ascii_lowercase() {
            return true;
        }
        peers
            .iter()
            .filter(|p| store::id(p.get("machine_id")) == id)
            .any(|p| {
                let peer = store::id(p.get("_id"));
                names
                    .primary
                    .get(&peer)
                    .into_iter()
                    .chain(names.aliases.get(&peer).into_iter().flatten())
                    .any(|n| query == n || query == format!("{n}.{suffix}"))
            })
    });
    let target = matches
        .next()
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "Registered peer not found"))?;
    if matches.next().is_some() {
        return Err(ApiError::bad_request(
            "Peer name is ambiguous; use its machine ID",
        ));
    }
    let target_id = target.get_object_id("_id").map_err(|_| denied())?;
    if target_id == source_id {
        return Err(ApiError::bad_request("Choose a different registered peer"));
    }
    Ok(Permit {
        source: source_id,
        target: target_id,
        owner,
        target_token: store::string(target, "token").to_owned(),
        request: request.clone(),
    })
}
