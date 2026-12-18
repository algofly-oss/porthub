use anyhow::{ensure, Result};
use hickory_proto::{
    op::{Message, MessageType, OpCode, ResponseCode},
    rr::{rdata::A, DNSClass, RData, Record, RecordType},
};
use porthub_mesh::dns_policy;
use porthub_network::policy::Snapshot;
use std::{collections::HashMap, net::Ipv4Addr};

pub const DNS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 53);
pub struct Resolver {
    pub zones: Vec<String>,
    records: HashMap<String, Ipv4Addr>,
    rules: Vec<dns_policy::Rule>,
}
pub enum Action {
    Answer(Vec<u8>),
    External,
}

impl Resolver {
    pub fn new(snapshot: &Snapshot, own: &str) -> Result<Self> {
        let mut zones = snapshot.dns_suffixes.clone();
        zones.push(
            own.split_once('.')
                .ok_or_else(|| anyhow::anyhow!("missing suffix"))?
                .1
                .into(),
        );
        for z in &mut zones {
            *z = z.trim_matches('.').to_ascii_lowercase();
            dns_policy::domain(&format!("host.{z}"))?;
        }
        zones.sort();
        zones.dedup();
        let mut records = HashMap::new();
        for peer in &snapshot.peers {
            for raw in std::iter::once(&peer.hostname).chain(&peer.aliases) {
                let name = dns_policy::domain(raw)?;
                ensure!(
                    zones.iter().any(|z| name.ends_with(&format!(".{z}"))),
                    "foreign name"
                );
                ensure!(
                    records.insert(name, peer.ip).is_none_or(|ip| ip == peer.ip),
                    "ambiguous name"
                );
            }
        }
        Ok(Self {
            zones,
            records,
            rules: dns_policy::prepare(&snapshot.dns_rules)?,
        })
    }
    pub fn query(&self, packet: &[u8]) -> Option<Action> {
        if packet.len() < 40
            || packet[0] != 0x45
            || packet[9] != 17
            || packet[22..24] != [0, 53]
            || packet[6] & 0x3f != 0
            || packet[7] != 0
            || packet[24..26] != ((packet.len() - 20) as u16).to_be_bytes()
        {
            return None;
        }
        let msg = Message::from_vec(&packet[28..]).ok()?;
        if msg.metadata.message_type != MessageType::Query
            || msg.metadata.op_code != OpCode::Query
            || msg.queries.len() != 1
        {
            return None;
        }
        let q = &msg.queries[0];
        let name = q
            .name()
            .to_ascii()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let blocked = dns_policy::matching(&self.rules, &name).is_some();
        if !blocked
            && !self
                .zones
                .iter()
                .any(|z| name == *z || name.ends_with(&format!(".{z}")))
        {
            return Some(Action::External);
        }
        let mut response = Message::new(msg.metadata.id, MessageType::Response, OpCode::Query);
        response.metadata.authoritative = true;
        response.metadata.recursion_desired = msg.metadata.recursion_desired;
        response.add_query(q.clone());
        if let Some(ip) = self.records.get(&name).filter(|_| !blocked) {
            if q.query_class() == DNSClass::IN && q.query_type() == RecordType::A {
                response.add_answer(Record::from_rdata(q.name().clone(), 2, RData::A(A(*ip))));
            }
        } else {
            response.metadata.response_code = ResponseCode::NXDomain;
        }
        Some(Action::Answer(reply(packet, &response.to_vec().ok()?)?))
    }
}

// IPv4 only. A zero UDP checksum is valid for IPv4.
pub fn reply(packet: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    if data.len() > 1352 || data.len() < 12 || data[..2] != packet[28..30] || data[2] & 128 == 0 {
        return None;
    }
    let mut out = vec![0u8; 28];
    out[0] = 0x45;
    out[8] = 64;
    out[9] = 17;
    out[2..4].copy_from_slice(&((28 + data.len()) as u16).to_be_bytes());
    out[12..16].copy_from_slice(&DNS.octets());
    out[16..20].copy_from_slice(&packet[12..16]);
    out[20..22].copy_from_slice(&53u16.to_be_bytes());
    out[22..24].copy_from_slice(&packet[20..22]);
    out[24..26].copy_from_slice(&((8 + data.len()) as u16).to_be_bytes());
    let mut sum = out[..20]
        .chunks_exact(2)
        .map(|x| u16::from_be_bytes([x[0], x[1]]) as u32)
        .sum::<u32>();
    while sum > 65535 {
        sum = (sum >> 16) + (sum & 65535);
    }
    out[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    out.extend_from_slice(data);
    Some(out)
}
