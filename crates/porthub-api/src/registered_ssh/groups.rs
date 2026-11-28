use super::*;
use futures_util::TryStreamExt;
use std::collections::HashMap;

const GROUPS: &str = "ssh_host_groups";

fn group_id(id: &str) -> ApiResult<ObjectId> {
    ObjectId::parse_str(id).map_err(|_| missing())
}
fn summary(id: ObjectId, name: &str, count: u64) -> Value {
    json!({"id":id.to_hex(),"name":name,"hostCount":count})
}

pub(super) async fn catalog(
    app: &App,
    owner: ObjectId,
    hosts: &[Document],
) -> ApiResult<Vec<Value>> {
    let mut counts = HashMap::new();
    for row in hosts {
        if let Ok(id) = row.get_object_id("group_id") {
            *counts.entry(id).or_insert(0u64) += 1;
        }
    }
    let mut groups = app
        .collection(GROUPS)
        .find(doc! {"user_id":owner})
        .sort(doc! {"name":1,"_id":1})
        .await?;
    let mut result = Vec::new();
    while let Some(row) = groups.try_next().await? {
        let id = row.get_object_id("_id").map_err(|_| unavailable())?;
        result.push(summary(
            id,
            store::string(&row, "name"),
            counts.get(&id).copied().unwrap_or(0),
        ));
    }
    Ok(result)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Name {
    name: String,
}
impl Name {
    fn validate(&self) -> ApiResult<&str> {
        let name = self.name.trim();
        if name.is_empty() || name.chars().count() > 80 || name.chars().any(char::is_control) {
            return Err(ApiError::bad_request(
                "Enter a folder name of 1 to 80 characters.",
            ));
        }
        Ok(name)
    }
}

pub(super) async fn create(
    State(app): State<Arc<App>>,
    h: HeaderMap,
    Json(req): Json<Name>,
) -> ApiResult<Json<Value>> {
    let _life = app.account_lifecycle.read().await;
    let owner = owner(&app, &h).await?;
    let name = req.validate()?;
    let id = ObjectId::new();
    app.collection(GROUPS)
        .insert_one(doc! {"_id":id,"user_id":owner,"name":name})
        .await?;
    Ok(Json(summary(id, name, 0)))
}
pub(super) async fn rename(
    State(app): State<Arc<App>>,
    h: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<Name>,
) -> ApiResult<Json<Value>> {
    let _life = app.account_lifecycle.read().await;
    let owner = owner(&app, &h).await?;
    let id = group_id(&id)?;
    let name = req.validate()?;
    let _guard = app.connection_lock.lock().await;
    let filter = doc! {"_id":id,"user_id":owner};
    if app
        .collection(GROUPS)
        .update_one(filter, doc! {"$set":{"name":name}})
        .await?
        .matched_count
        != 1
    {
        return Err(missing());
    }
    let count = app
        .collection(vault::COLLECTION)
        .count_documents(doc! {"user_id":owner,"group_id":id})
        .await?;
    Ok(Json(summary(id, name, count)))
}
pub(super) async fn delete(
    State(app): State<Arc<App>>,
    h: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    let _life = app.account_lifecycle.read().await;
    let owner = owner(&app, &h).await?;
    let id = group_id(&id)?;
    let _guard = app.connection_lock.lock().await;
    let filter = doc! {"_id":id,"user_id":owner};
    if app
        .collection(GROUPS)
        .find_one(filter.clone())
        .await?
        .is_none()
    {
        return Err(missing());
    }
    app.collection(vault::COLLECTION)
        .update_many(
            doc! {"user_id":owner,"group_id":id},
            doc! {"$unset":{"group_id":""}},
        )
        .await?;
    app.collection(GROUPS).delete_one(filter).await?;
    Ok(StatusCode::NO_CONTENT)
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Move {
    // This field must be present. Explicit null moves the host to the root.
    group_id: Value,
}
pub(super) async fn assign(
    State(app): State<Arc<App>>,
    h: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<Move>,
) -> ApiResult<StatusCode> {
    let _life = app.account_lifecycle.read().await;
    let owner = owner(&app, &h).await?;
    let id = group_id(&id)?;
    let _guard = app.connection_lock.lock().await;
    let update = match req.group_id {
        Value::Null => doc! {"$unset":{"group_id":""}},
        Value::String(group) => {
            let group = group_id(&group)?;
            if app
                .collection(GROUPS)
                .find_one(doc! {"_id":group,"user_id":owner})
                .await?
                .is_none()
            {
                return Err(missing());
            }
            doc! {"$set":{"group_id":group}}
        }
        _ => return Err(ApiError::bad_request("Invalid SSH folder ID.")),
    };
    if app
        .collection(vault::COLLECTION)
        .update_one(doc! {"user_id":owner,"_id":id}, update)
        .await?
        .matched_count
        != 1
    {
        return Err(missing());
    }
    Ok(StatusCode::NO_CONTENT)
}
