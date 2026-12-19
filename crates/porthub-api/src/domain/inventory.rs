//! Serialization shared by inventory routes, realtime updates and operator
//! reports. Raw Mongo records (including private credentials) are never returned.
use crate::{App, store};
use mongodb::bson::{Bson, DateTime, Document, doc, oid::ObjectId};
use serde_json::{Value, json};
use std::collections::HashSet;

pub fn default_field(document: &Document, key: &str, default: Value) -> Value {
    document.get(key).map(store::json).unwrap_or(default)
}

pub fn hostname(machine: &Document) -> String {
    ["hostname_override", "client_hostname", "hostname"]
        .iter()
        .map(|key| store::string(machine, key).trim())
        .find(|name| !name.is_empty())
        .unwrap_or("")
        .to_owned()
}

pub fn group_ids(machine: &Document) -> Vec<ObjectId> {
    let mut seen = HashSet::new();
    let mut groups: Vec<ObjectId> = machine
        .get_array("group_ids")
        .into_iter()
        .flatten()
        .filter_map(|value| match value {
            Bson::ObjectId(id) => Some(*id),
            Bson::String(value) => ObjectId::parse_str(value).ok(),
            _ => None,
        })
        .filter(|id| seen.insert(*id))
        .collect();
    if groups.is_empty() {
        let value = machine.get("group_id");
        if let Some(id) = value.and_then(|value| match value {
            Bson::ObjectId(id) => Some(*id),
            Bson::String(value) => ObjectId::parse_str(value).ok(),
            _ => None,
        }) {
            groups.push(id);
        }
    }
    groups
}

pub fn status(app: &App, machine: &Document) -> &'static str {
    status_at(app, machine, DateTime::now())
}

pub fn status_at(app: &App, machine: &Document, now: DateTime) -> &'static str {
    if machine.get_bool("enabled") == Ok(false) {
        return "disabled";
    }
    if store::string(machine, "kind") == "virtual_host" {
        return "unknown";
    }
    let seen = machine
        .get_datetime("last_seen_at")
        .map(|date| date.timestamp_millis())
        .unwrap_or(i64::MIN);
    if machine.get_bool("private_presence") == Ok(true) {
        return if machine.get_bool("private_owner_revoked") == Ok(true)
            || now.timestamp_millis().saturating_sub(seen) >= 30_000 {
            "offline"
        } else {
            "online"
        };
    }
    if seen
        < now
            .timestamp_millis()
            .saturating_sub(app.config.machine_online_ttl_millis)
    {
        return "offline";
    }
    if machine.get_bool("auth_required").unwrap_or(false) {
        "auth_required"
    } else {
        "online"
    }
}

/// Resolve serving machines after pagination. Only workspace-local display and status fields are joined.
pub fn serving_machine_lookup(owner: Bson) -> Document {
    let owner_id = store::id(Some(&owner));
    doc! {"$lookup":{"from":"machines","localField":"virtual_parent","foreignField":"_id",
    "pipeline":[{"$match":{"user_id":owner,"deletion_pending":{"$ne":true}}},
                {"$set":{"_peer_id":{"$concat":[owner_id,":",{"$toString":"$_id"}]}}},
                {"$lookup":{"from":"private_peers","localField":"_peer_id","foreignField":"_id","pipeline":[{"$match":{"enabled":true}},{"$project":{"virtual_host_provider":1,"last_seen_at":1}}],"as":"_private"}},
                {"$project":{"name":1,"enabled":1,"private_owner_revoked":1,"_private":1}}],"as":"_provider"}}
}

pub fn provider_health(machine: &Document, peer: Option<&Document>) -> (bool, bool) {
    let active = peer.filter(|p| p.get_bool("enabled") != Ok(false));
    let online = machine.get_bool("enabled") != Ok(false)
        && machine.get_bool("private_owner_revoked") != Ok(true)
        && active.and_then(|p|p.get_datetime("last_seen_at").ok()).is_some_and(|seen|
            DateTime::now().timestamp_millis().saturating_sub(seen.timestamp_millis()) < 30_000);
    (online, active.is_some_and(|p| p.get_bool("virtual_host_provider") == Ok(true)))
}

/// Missing/expired reports are deliberately unknown, including older agents.
pub fn status_expression(native_cutoff: DateTime) -> Document {
    let now = DateTime::now();
    let target_cutoff = DateTime::from_millis(now.timestamp_millis() - 60_000);
    let provider_cutoff = DateTime::from_millis(now.timestamp_millis() - 30_000);
    let virtual_status = doc!{"$let":{"vars":{"provider":{"$arrayElemAt":["$_provider",0]}},"in":{
        "$let":{"vars":{"lease":{"$arrayElemAt":["$$provider._private",0]}},"in":{
            "$switch":{"branches":[
                {"case":{"$eq":[{"$ifNull":["$$provider",Bson::Null]},Bson::Null]},"then":"unknown"},
                {"case":{"$or":[{"$eq":["$$provider.enabled",false]},{"$eq":["$$provider.private_owner_revoked",true]},{"$lte":[{"$ifNull":["$$lease.last_seen_at",DateTime::from_millis(0)]},provider_cutoff]}]},"then":"offline"},
                {"case":{"$ne":[{"$ifNull":["$$lease.virtual_host_provider",false]},true]},"then":"unknown"},
                {"case":{"$and":[{"$gt":["$virtual_target_checked_at",target_cutoff]},{"$lte":["$virtual_target_checked_at",now]},{"$eq":["$virtual_target_reachable",true]}]},"then":"online"},
                {"case":{"$and":[{"$gt":["$virtual_target_checked_at",target_cutoff]},{"$lte":["$virtual_target_checked_at",now]},{"$eq":["$virtual_target_reachable",false]}]},"then":"offline"}
            ],"default":"unknown"}
        }}
    }}};
    let private_status = doc! {"$cond":[{"$or":[
        {"$eq":["$private_owner_revoked",true]},
        {"$lte":[{"$ifNull":["$last_seen_at",DateTime::from_millis(0)]},provider_cutoff]}
    ]},"offline","online"]};
    doc!{"$cond":[{"$eq":["$enabled",false]},"disabled",{"$cond":[{"$eq":["$kind","virtual_host"]},virtual_status,
        {"$cond":[{"$eq":["$private_presence",true]},private_status,
        {"$cond":[{"$lt":[{"$ifNull":["$last_seen_at",DateTime::from_millis(0)]},native_cutoff]},"offline",{"$cond":[{"$eq":["$auth_required",true]},"auth_required","online"]}]}
    ]}]}]}
}

pub fn target_health(record: &Document) -> Value {
    let checked = record.get_datetime("virtual_target_checked_at").ok();
    let fresh = checked.is_some_and(|at| (0..60_000).contains(&DateTime::now().timestamp_millis().saturating_sub(at.timestamp_millis())));
    let state = if fresh {
        match record.get_bool("virtual_target_reachable") { Ok(true)=>"reachable", Ok(false)=>"unreachable", _=>"unknown" }
    } else { "unknown" };
    json!({"state":state,"checked_at":checked.map(|v|v.timestamp_millis()),"valid_for_ms":60_000})
}

pub fn describe_virtual(
    row: &mut Value,
    record: &Document,
    provider: Option<&Document>,
    private_peer: Option<&Document>,
) {
    let Ok(parent) = record.get_object_id("virtual_parent") else {
        return;
    };
    let stored = record.get_document("via").ok();
    let mut via = json!({"id":parent.to_hex(),"name":provider.or(stored).map(|d|store::string(d,"name")).unwrap_or("")});
    if let Some(machine) = provider {
        let private_peer = private_peer.or_else(|| machine.get_array("_private").ok()?.first()?.as_document());
        let (online, supported) = provider_health(machine, private_peer);
        via["online"] = json!(online);
        via["supports_virtual_hosts"] = json!(supported);
    }
    if row["kind"] != "machine" {
        row["kind"] = json!("virtual_host");
    }
    let health = target_health(record);
    let status = if record.get_bool("enabled") == Ok(false) { "disabled" }
        else if via["online"] == false { "offline" }
        else if via["online"] != true || via["supports_virtual_hosts"] != true { "unknown" }
        else { match health["state"].as_str() { Some("reachable")=>"online", Some("unreachable")=>"offline", _=>"unknown" } };
    row["connection_status"] = json!(status);
    row["is_active"] = json!(status == "online");
    row["target_health"] = health;
    row["via"] = via;
    row["target_ip"] = store::field(record, "target_ip");
}

pub fn joined_provider(record: &Document) -> Option<&Document> {
    record.get_array("_provider").ok()?.first()?.as_document()
}

pub fn machine(app: &App, machine: &Document) -> Value {
    if store::string(machine, "kind") == "virtual_host" {
        let mut row = json!({"_id":store::id(machine.get("_id")),"name":store::field(machine,"name"),
            "group_ids":group_ids(machine).iter().map(|id|id.to_hex()).collect::<Vec<_>>(),
            "enabled":default_field(machine,"enabled",json!(true)),"connection_status":"unknown"});
        describe_virtual(&mut row, machine, joined_provider(machine), None);
        return row;
    }
    let status = status(app, machine);
    let latest_client_version = app.client_version();
    let version = store::string(machine, "client_version").trim();
    let request = store::string(machine, "client_update_request_id").trim();
    let handled = store::string(machine, "client_update_last_handled_request_id").trim();
    let mut output = json!({
        "_id":store::id(machine.get("_id")),"user_id":store::id(machine.get("user_id")),"name":default_field(machine,"name",json!("")),
        "aliases":machine.get_array("aliases").cloned().unwrap_or_default().iter().map(store::json).collect::<Vec<_>>(),
        "private_domains":crate::domain::private_domains::from_document(machine),
        "hostname":hostname(machine),"group_ids":group_ids(machine).iter().map(|id|id.to_hex()).collect::<Vec<_>>(),
        "enabled":default_field(machine,"enabled",json!(true)),"telegram_alerts_excluded":machine.get_bool("telegram_alerts_excluded").unwrap_or(false),
        "local_ip":default_field(machine,"local_ip",default_field(machine,"ip_address",json!(""))),"public_ip":default_field(machine,"public_ip",json!("")),
        "device_binding":match machine.get_str("device_key"){Ok("pending")=>"pending",Ok(_)=>"bound",Err(_)=>"unbound"},
        "device_rejected_at":machine.get_datetime("device_rejected_at").ok().map(|d|crate::store::datetime(d.timestamp_millis())),
        "registration_protected":crate::auth::secret_access::protected(machine),"is_active":matches!(status,"online"|"auth_required"),"connection_status":status,
        "ssh_terminal_state":machine.get_str("ssh_terminal_state").unwrap_or("upgrade_required"),
        "auth_required":status=="auth_required","client_version":version,"latest_client_version":latest_client_version,
        "client_update_available":!version.is_empty() && super::machine_client::client_update_available(version, &latest_client_version),"client_update_requested":!request.is_empty() && request!=handled,
        "client_update_request_id":request,
    });
    for key in [
        "client_hostname",
        "client_os",
        "client_arch",
        "client_os_id",
        "client_os_name",
        "client_country",
        "hostname_override",
        "client_setup_public_base_url",
        "client_setup_rathole_server_address",
        "client_setup_service_domain",
        "client_update_target_version",
    ] {
        output[key] = json!(store::string(machine, key).trim());
    }
    for key in [
        "client_update_requested_at",
        "client_updated_at",
        "last_seen_at",
        "created_at",
        "updated_at",
    ] {
        output[key] = store::field(machine, key);
    }
    output
}

pub fn connection(app: &App, connection: &Document, machine: Option<&Document>) -> Value {
    let mut output = json!({
        "_id":store::id(connection.get("_id")),"user_id":store::id(connection.get("user_id")),"machine_id":store::id(connection.get("machine_id")),
        "service_name":default_field(connection,"service_name",json!("")),"service_description":default_field(connection,"service_description",json!("")),
        "internal_ip":default_field(connection,"internal_ip",default_field(connection,"internalIp",json!("0.0.0.0"))),
        "internal_port":store::field(connection,"internal_port"),"external_port":store::field(connection,"external_port"),
        "external_bind_ip":default_field(connection,"external_bind_ip",json!("0.0.0.0")),
        "enabled":default_field(connection,"enabled",json!(true)),"auto_refresh_enabled":default_field(connection,"auto_refresh_enabled",json!(false)),
        "temporary":default_field(connection,"temporary",json!(false)),"managed_by":default_field(connection,"managed_by",Value::Null),
        "exposure_id":default_field(connection,"exposure_id",Value::Null),"lease_expires_at":default_field(connection,"lease_expires_at",Value::Null),
        "firewall":crate::firewall::policy(connection),
        "public_access":{"mode":connection.get_document("public_access").ok().map(|value| if value.get_bool("pin") == Ok(true) {"pin"} else {"key"}).unwrap_or("off")},
    });
    for key in [
        "auto_refresh_interval_minutes",
        "auto_refreshed_at",
        "auto_refresh_next_at",
        "created_at",
        "updated_at",
    ] {
        output[key] = store::field(connection, key);
    }
    if let Some(machine) = machine {
        let status = status(app, machine);
        output["machine_name"] = default_field(machine, "name", json!(""));
        output["machine_hostname"] = json!(hostname(machine));
        output["machine_local_ip"] = default_field(
            machine,
            "local_ip",
            default_field(machine, "ip_address", json!("")),
        );
        output["machine_public_ip"] = default_field(machine, "public_ip", json!(""));
        output["machine_enabled"] = default_field(machine, "enabled", json!(true));
        output["machine_is_active"] = json!(matches!(status, "online" | "auth_required"));
        output["machine_connection_status"] = json!(status);
    } else {
        output["machine_name"] = default_field(connection, "host_name", json!(""));
        output["machine_hostname"] = default_field(connection, "host_id", json!(""));
        output["machine_local_ip"] = default_field(connection, "host_ip", json!(""));
        output["machine_public_ip"] = json!("");
        output["machine_enabled"] = json!(true);
        output["machine_is_active"] = json!(false);
        output["machine_connection_status"] = json!("unknown");
    }
    output
}
