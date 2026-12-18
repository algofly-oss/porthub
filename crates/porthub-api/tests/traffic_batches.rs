use anyhow::{ensure, Result};
use mongodb::bson::{doc, oid::ObjectId, Bson, DateTime};
use porthub_api::{config::Config, firewall_history, inventory_traffic};
mod support;
use support::Case;

#[tokio::test]
#[ignore = "requires isolated MongoDB via PORTHUB_TEST_MONGO_URI"]
async fn chart_matches_full_detail_across_batches() -> Result<()> {
    let case = Case::new(Config::default()).await?;
    let result =
        async {
            let owner = ObjectId::new();
            let id = ObjectId::new();
            let now = DateTime::now().timestamp_millis() / 1000;
            case.app.collection("connections").insert_one(doc! {
            "_id": id, "user_id": owner, "machine_id": ObjectId::new(), "external_port": 12345
        }).await?;
            let mut rows = Vec::new();
            for i in 0..1200 {
                let timestamp = now - i;
                rows.push(doc! {
                    "owner_id":owner, "connection_id":id, "timestamp":timestamp,
                    "sample":{"timestamp":timestamp, "in_bytes":i, "out_bytes":10,
                              "interval_seconds":2, "incoming_ips":["192.0.2.1"]}
                });
            }
            rows.push(doc! {
                "owner_id":ObjectId::new(), "connection_id":id, "timestamp":now,
                "sample":{"timestamp":now, "in_bytes":999999}
            });
            case.app
                .collection(firewall_history::COLLECTION)
                .insert_many(rows)
                .await?;
            let owner = Bson::ObjectId(owner);
            let full = firewall_history::read(&case.app, &owner, &[id]).await?;
            let detail = &full[&id.to_hex()];
            ensure!(detail.len() == 1200 && detail[0]["incoming_ips"][0] == "192.0.2.1");
            let snapshot = inventory_traffic::snapshot(&case.app, &owner)
                .await
                .map_err(|e| anyhow::anyhow!("{}", e.detail))?;
            let samples = &snapshot.ports[&id.to_hex()];
            ensure!(samples == &inventory_traffic::numeric(detail));
            ensure!(samples.len() == 1200 && samples[1199].in_bytes == 0.0);
            Ok(())
        }
        .await;
    case.db.drop().await?;
    result
}
