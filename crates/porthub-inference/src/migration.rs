use std::{collections::HashMap, path::PathBuf};

use anyhow::{ensure, Context};
use mongodb::{
    bson::{doc, DateTime},
    error::ErrorKind,
    options::WriteConcern,
};
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use tokio::sync::mpsc;

use crate::{
    config::Gateway,
    store::{
        legacy_sequence, site_of, GatewayRecord, Group, KeyRecord, ProviderCredential, Store, Usage,
    },
};

const MIGRATION: &str = "sqlite-v1";

enum Batch {
    Gateways(Vec<GatewayRecord>),
    Groups(Vec<Group>),
    Seeded(Vec<String>),
    Usage(Vec<Usage>),
}

pub async fn import(store: &Store, path: PathBuf) -> anyhow::Result<()> {
    let prior = store.metadata.find_one(doc! {"_id":MIGRATION}).await?;
    if prior.as_ref().and_then(|doc| doc.get_bool("complete").ok()) == Some(true) {
        return Ok(());
    }
    if !path.exists() {
        ensure!(
            prior.is_none(),
            "The incomplete inference migration requires its SQLite source"
        );
        store
            .metadata
            .insert_one(doc! {"_id":MIGRATION,"complete":true,"source":"none"})
            .await?;
        return Ok(());
    }
    if prior.is_none() {
        ensure!(
            store.gateways.estimated_document_count().await? == 0
                && store.groups.estimated_document_count().await? == 0
                && store.usage.estimated_document_count().await? == 0,
            "Inference MongoDB collections already contain data without an import record"
        );
        store
            .metadata
            .insert_one(doc! {"_id":MIGRATION,"complete":false,"source":"sqlite"})
            .await?;
    }
    let (tx, mut rx) = mpsc::channel(3);
    let reader = tokio::task::spawn_blocking(move || read(path, tx));
    let mut counts = [0i64; 4];
    while let Some(batch) = rx.recv().await {
        match batch {
            Batch::Gateways(gateways) => {
                for record in gateways {
                    store
                        .gateways
                        .replace_one(doc! {"_id":&record.id}, &record)
                        .upsert(true)
                        .await?;
                    counts[0] += 1;
                }
            }
            Batch::Groups(groups) => {
                for group in groups {
                    store
                        .groups
                        .replace_one(doc! {"_id":&group.id}, &group)
                        .upsert(true)
                        .await?;
                    counts[1] += 1;
                }
            }
            Batch::Seeded(owners) => {
                for owner in owners {
                    store
                        .metadata
                        .update_one(
                            doc! {"_id":format!("seed:{owner}")},
                            doc! {"$set":{"owner":owner}},
                        )
                        .upsert(true)
                        .await?;
                    counts[2] += 1;
                }
            }
            Batch::Usage(records) => {
                let count = records.len() as i64;
                match store.usage.insert_many(records).ordered(false).await {
                    Ok(_) => {}
                    Err(error)
                        if matches!(error.kind.as_ref(), ErrorKind::InsertMany(failure)
                        if failure.write_concern_error.is_none() && failure.write_errors.as_ref().is_some_and(|errors|
                            !errors.is_empty() && errors.iter().all(|error| error.code == 11000))) =>
                        {}
                    Err(error) => return Err(error.into()),
                }
                counts[3] += count;
            }
        }
    }
    reader.await??;
    ensure!(
        store.gateways.count_documents(doc! {}).await? == counts[0] as u64
            && store.groups.count_documents(doc! {}).await? == counts[1] as u64
            && store.usage.count_documents(doc! {}).await? == counts[3] as u64,
        "Inference SQLite import count verification failed"
    );
    store
        .metadata
        .update_one(
            doc! {"_id":MIGRATION},
            doc! {"$set":{"complete":true,"gateways":counts[0],"groups":counts[1],
            "seeded":counts[2],"usage":counts[3],"completed_at":DateTime::now()}},
        )
        .write_concern(WriteConcern::builder().journal(true).build())
        .await?;
    tracing::info!(
        gateways = counts[0],
        groups = counts[1],
        usage = counts[3],
        "Imported inference data from SQLite into MongoDB"
    );
    Ok(())
}

fn read(path: PathBuf, sender: mpsc::Sender<Batch>) -> anyhow::Result<()> {
    let mut connection = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let tx = connection.transaction()?;
    let mut rows = tx.prepare("SELECT g.rowid,g.id,g.owner,g.config,g.revision,s.slug FROM gateways g JOIN gateway_slugs s ON s.gateway=g.id ORDER BY g.rowid")?;
    let mut gateway_rows = rows.query([])?;
    let mut gateways = Vec::new();
    while let Some(row) = gateway_rows.next()? {
        let sequence = row.get(0)?;
        let gid: String = row.get(1)?;
        let owner: String = row.get(2)?;
        let config: Gateway = serde_json::from_str(&row.get::<_, String>(3)?)?;
        let mut credential_query =
            tx.prepare("SELECT provider,sealed FROM credentials WHERE gateway=?")?;
        let credentials = credential_query
            .query_map([&gid], |p| {
                Ok((p.get::<_, String>(0)?, p.get::<_, Vec<u8>>(1)?))
            })?
            .map(|value| -> anyhow::Result<_> {
                let (provider, sealed) = value?;
                Ok(ProviderCredential {
                    provider,
                    sealed: String::from_utf8(sealed)?,
                })
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        let mut key_query = tx.prepare("SELECT k.id,k.name,k.prefix,k.digest,k.scope,k.expires,k.revoked,s.sealed
            FROM keys k LEFT JOIN client_secrets s ON s.key_id=k.id WHERE k.gateway=? ORDER BY k.rowid")?;
        let mut key_rows = key_query.query([&gid])?;
        let mut keys = Vec::new();
        while let Some(key) = key_rows.next()? {
            let sealed: Option<Vec<u8>> = key.get(7)?;
            keys.push(KeyRecord {
                id: key.get(0)?,
                name: key.get(1)?,
                prefix: key.get(2)?,
                digest: key.get(3)?,
                scope: serde_json::from_str(&key.get::<_, String>(4)?)?,
                expires: key.get(5)?,
                revoked: key.get(6)?,
                sealed: sealed.map(String::from_utf8).transpose()?,
            });
        }
        gateways.push(GatewayRecord {
            id: gid,
            site: site_of(&owner).into(),
            owner,
            slug: row.get(5)?,
            created: legacy_sequence(sequence),
            config,
            revision: row.get(4)?,
            version: 1,
            credentials,
            keys,
        });
    }
    ensure!(
        gateways.len() as i64
            == tx.query_row("SELECT COUNT(*) FROM gateways", [], |r| r.get::<_, i64>(0))?,
        "An inference gateway is missing its slug"
    );
    sender
        .blocking_send(Batch::Gateways(gateways))
        .context("Inference gateway import stopped")?;

    let groups = {
        let mut groups = tx.prepare("SELECT id,owner,name FROM gateway_groups")?;
        let records = groups.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;
        records.collect::<rusqlite::Result<Vec<_>>>()?
    };
    let mut members = HashMap::<String, Vec<String>>::new();
    let mut membership =
        tx.prepare("SELECT group_id,gateway_id FROM gateway_group_members ORDER BY gateway_id")?;
    let mut records = membership.query([])?;
    while let Some(record) = records.next()? {
        members
            .entry(record.get(0)?)
            .or_default()
            .push(record.get(1)?);
    }
    let groups = groups
        .into_iter()
        .map(|(id, owner, name)| Group {
            members: members.remove(&id).unwrap_or_default(),
            id,
            owner,
            name_fold: name.to_ascii_lowercase(),
            name,
        })
        .collect();
    sender
        .blocking_send(Batch::Groups(groups))
        .context("Inference group import stopped")?;

    if tx
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='initial_gateway'",
            [],
            |_| Ok(()),
        )
        .optional()?
        .is_some()
    {
        let mut query = tx.prepare("SELECT owner FROM initial_gateway")?;
        let seeded = query
            .query_map([], |row| row.get(0))?
            .collect::<rusqlite::Result<Vec<String>>>()?;
        sender
            .blocking_send(Batch::Seeded(seeded))
            .context("Inference seed import stopped")?;
    }

    let mut query = tx.prepare("SELECT rowid,id,gateway,stamp,key_id,alias,provider,status,ms,ttft,input,output,cached,style,skills,injected_bytes,reason,cost FROM usage ORDER BY rowid")?;
    let records = query.query_map([], |r| {
        let stamp: i64 = r.get(3)?;
        Ok(Usage {
            sequence: legacy_sequence(r.get(0)?),
            id: r.get(1)?,
            gateway: r.get(2)?,
            stamp,
            recorded: DateTime::from_millis(stamp.saturating_mul(1000)),
            key_id: r.get(4)?,
            alias: r.get(5)?,
            provider: r.get(6)?,
            status: r.get(7)?,
            ms: r.get(8)?,
            ttft: r.get(9)?,
            input: r.get(10)?,
            output: r.get(11)?,
            cached: r.get(12)?,
            style: r.get(13)?,
            skills: r.get(14)?,
            injected_bytes: r.get(15)?,
            reason: r.get(16)?,
            cost: r.get(17)?,
        })
    })?;
    let mut batch = Vec::with_capacity(500);
    for record in records {
        batch.push(record?);
        if batch.len() == 500 {
            sender
                .blocking_send(Batch::Usage(std::mem::replace(
                    &mut batch,
                    Vec::with_capacity(500),
                )))
                .context("Inference usage import stopped")?;
        }
    }
    if !batch.is_empty() {
        sender
            .blocking_send(Batch::Usage(batch))
            .context("Inference usage import stopped")?;
    }
    Ok(())
}
