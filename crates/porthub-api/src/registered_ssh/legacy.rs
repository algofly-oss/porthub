//! Account-owned, reachable SSH endpoints for agents predating the SSH bridge.
use super::*;
use futures_util::TryStreamExt;
use mongodb::bson::DateTime;
use std::net::{IpAddr, SocketAddr};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Endpoint {
    pub address: SocketAddr,
    mapping: Option<ObjectId>,
}
fn eligible(record: &Document) -> bool {
    matches!(
        record.get_str("ssh_terminal_state").ok(),
        None | Some("upgrade_required")
    )
}
fn selected(record: &Document, host: &str, port: u16) -> Option<Endpoint> {
    let ip: IpAddr = host.parse().ok()?;
    if !porthub_egress::destination::permitted(ip, true, &[]) {
        return None;
    }
    ["local_ip", "public_ip"]
        .iter()
        .any(|field| {
            record
                .get_str(field)
                .ok()
                .and_then(|s| s.parse::<IpAddr>().ok())
                == Some(ip)
        })
        .then_some(Endpoint {
            address: SocketAddr::new(ip, port),
            mapping: None,
        })
}
fn exposed(mapping: &Document, record: &Document, gateway: IpAddr) -> Option<Endpoint> {
    let target = mapping
        .get_str("internal_ip")
        .or_else(|_| mapping.get_str("internalIp"))
        .ok()?;
    let own = record
        .get_str("local_ip")
        .ok()
        .and_then(|s| s.parse::<IpAddr>().ok());
    let local = target
        .parse::<IpAddr>()
        .ok()
        .is_some_and(|ip| ip.is_loopback() || Some(ip) == own);
    let bind = mapping
        .get_str("external_bind_ip")
        .unwrap_or("0.0.0.0")
        .parse::<IpAddr>()
        .ok()?;
    if (!local && target != "localhost")
        || (!bind.is_unspecified() && bind != gateway)
        || mapping
            .get("public_access")
            .is_some_and(|v| !matches!(v, mongodb::bson::Bson::Null))
        || crate::firewall::policy(mapping)["is_public"] != true
        || !porthub_egress::destination::permitted(gateway, true, &[])
    {
        return None;
    }
    let port = u16::try_from(crate::firewall::port(mapping)?)
        .ok()
        .filter(|v| *v > 0)?;
    Some(Endpoint {
        address: SocketAddr::new(gateway, port),
        mapping: Some(mapping.get_object_id("_id").ok()?),
    })
}
pub(super) async fn candidates(
    app: &App,
    owner: ObjectId,
    id: ObjectId,
    host: &str,
    port: u16,
) -> ApiResult<Option<Vec<Endpoint>>> {
    let record=app.collection("machines").find_one(doc!{"user_id":owner,"_id":id,"enabled":{"$ne":false},"deletion_pending":{"$ne":true},"kind":{"$ne":"virtual_host"}}).await?.ok_or_else(missing)?;
    if !eligible(&record) {
        return Ok(None);
    }
    if record.get_bool("private_owner_revoked") == Ok(true)
        || crate::domain::inventory::status(app, &record) != "online"
    {
        return Err(unavailable());
    }
    let mut endpoints = selected(&record, host, port)
        .into_iter()
        .collect::<Vec<_>>();
    let gateway = app
        .config
        .gateway_public_ip
        .as_deref()
        .and_then(|s| s.parse::<IpAddr>().ok())
        .or_else(|| app.gateway_origin.cached().map(|o| IpAddr::V4(o.public_ip)));
    if let Some(gateway) = gateway {
        let mut rows=app.collection("connections").find(doc!{"user_id":owner,"machine_id":id,"internal_port":i32::from(port),"enabled":{"$ne":false},"$or":[{"temporary":{"$ne":true}},{"lease_expires_at":{"$gt":DateTime::now()}}]}).sort(doc!{"external_port":1}).await?;
        while let Some(row) = rows.try_next().await? {
            if let Some(endpoint) = exposed(&row, &record, gateway) {
                endpoints.push(endpoint);
            }
            if endpoints.len() >= 8 {
                break;
            }
        }
    }
    Ok(Some(endpoints))
}
