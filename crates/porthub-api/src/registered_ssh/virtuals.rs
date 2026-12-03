//! A registered virtual host belongs to one published child assignment on one provider.
use super::*;
use std::net::Ipv4Addr;

#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Binding {
    pub(crate) child: ObjectId,
    pub(crate) provider: ObjectId,
    pub(crate) generation: String,
    pub(crate) target: Ipv4Addr,
}

pub(super) fn assigned(machine: &Document, child: &Document, parent: &Document) -> bool {
    let Ok(provider) = machine.get_object_id("virtual_parent") else {
        return false;
    };
    // Before the provider first syncs, a published child has no parent_hash.
    // Older valid enrollments also omit enrollment_generation (stored as null on the child).
    // A live dial separately requires the current authenticated parent via parent_valid.
    child.get_bool("virtual_published") == Ok(true)
        && child.get_str("kind") == Ok("virtual_host")
        && child.get_object_id("virtual_parent") == Ok(provider)
        && child.get_object_id("machine_id") == machine.get_object_id("_id")
        && child
            .get_str("target_ip")
            .is_ok_and(|target| machine.get_str("target_ip") == Ok(target))
        && parent.get_object_id("machine_id") == Ok(provider)
        && !parent.contains_key("virtual_parent")
        && child.get_str("parent_generation").ok() == parent.get_str("enrollment_generation").ok()
        && parent.get_str("credential_hash").is_ok_and(|hash| {
            !hash.is_empty()
                && (child.get_str("parent_hash") == Ok(hash)
                    || (!child.contains_key("parent_hash")
                        && !child.contains_key("credential_hash")))
        })
}

pub(super) async fn assignment(
    app: &App,
    owner: ObjectId,
    machine: &Document,
) -> ApiResult<Document> {
    let child = machine.get_object_id("_id").map_err(|_| missing())?;
    let provider = machine
        .get_object_id("virtual_parent")
        .map_err(|_| missing())?;
    let peers = app.collection("private_peers");
    let mut records = Vec::new();
    use futures_util::TryStreamExt;
    let mut cursor = peers.find(doc!{"owner_id":owner,"workspace_id":owner,"enabled":true,"virtual_deleting":{"$ne":true},"machine_id":{"$in":[child,provider]}})
        .projection(doc!{"machine_id":1,"kind":1,"virtual_parent":1,"virtual_published":1,"target_ip":1,"hostname":1,"ip":1,"parent_hash":1,"parent_generation":1,"credential_hash":1,"enrollment_generation":1,"workspace_id":1})
        .await?;
    while let Some(record) = cursor.try_next().await? {
        records.push(record);
    }
    let parent_peer = records
        .iter()
        .find(|p| p.get_object_id("machine_id") == Ok(provider))
        .ok_or_else(missing)?;
    let child_peer = records
        .iter()
        .find(|p| p.get_object_id("machine_id") == Ok(child))
        .ok_or_else(missing)?;
    if !assigned(machine, child_peer, parent_peer) || app.collection("machines").count_documents(
        doc!{"_id":provider,"user_id":owner,"kind":{"$ne":"virtual_host"},"enabled":{"$ne":false},"deletion_pending":{"$ne":true},"private_owner_revoked":{"$ne":true}}).await? != 1 {
        return Err(missing());
    }
    Ok(child_peer.clone())
}

pub(crate) async fn binding(app: &App, owner: ObjectId, child: ObjectId) -> ApiResult<Binding> {
    let machine = app.collection("machines").find_one(doc!{"_id":child,"user_id":owner,"kind":"virtual_host","enabled":true,"deletion_pending":{"$ne":true},"private_owner_revoked":{"$ne":true}})
        .projection(doc!{"virtual_parent":1,"target_ip":1}).await?.ok_or_else(missing)?;
    let peer = assignment(app, owner, &machine).await?;
    if !crate::routes::virtual_hosts::parent_valid(app, &peer).await? {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "The virtual host provider is offline or its assignment has expired.",
        ));
    }
    let provider = machine
        .get_object_id("virtual_parent")
        .map_err(|_| missing())?;
    if app
        .collection("machines")
        .count_documents(doc! {"_id":provider,"user_id":owner,"ssh_terminal_state":"disabled"})
        .await?
        > 0
    {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "SSH terminal access is disabled on the virtual host provider.",
        ));
    }
    Ok(Binding {
        child,
        provider,
        generation: peer
            .get_str("enrollment_generation")
            .map_err(|_| missing())?
            .to_owned(),
        target: peer
            .get_str("target_ip")
            .ok()
            .and_then(|s| s.parse::<Ipv4Addr>().ok())
            .filter(|ip| ip.is_private())
            .ok_or_else(missing)?,
    })
}
