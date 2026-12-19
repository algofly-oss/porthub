//! Relay-only private client. No exit-node negotiation or default routes.
use crate::{
    dns::{self, Resolver},
    enrollment::{client, Profile},
};
use anyhow::{ensure, Result};
use futures_util::{SinkExt, StreamExt};
use porthub_mesh::relay_origin;
use porthub_network::policy::{Engine, Packet, PeerInfo, Snapshot};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr},
    time::{Duration, Instant},
};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, watch},
    time::{sleep, timeout},
};
use tokio_tungstenite::{
    connect_async,
    tungstenite::{client::IntoClientRequest, Message},
};

mod provider;
pub(crate) use provider::Lan;

struct Plane {
    engine: Engine,
    peers: HashMap<Ipv4Addr, PeerInfo>,
    own: Ipv4Addr,
    dns: Resolver,
    config: Value,
}
impl Plane {
    fn apply(profile: &Profile, mut snapshot: Snapshot, mut engine: Engine) -> Result<Self> {
        ensure!(
            snapshot.self_ == profile.peer()
                && snapshot.workspace == profile.workspace()
                && snapshot.sparse.is_none()
                && snapshot.pair_acl.is_none(),
            "unexpected lease"
        );
        let me = snapshot
            .peers
            .iter()
            .find(|p| p.id == snapshot.self_)
            .ok_or_else(|| anyhow::anyhow!("missing phone"))?;
        let dns = Resolver::new(&snapshot, &me.hostname)?;
        let own = me.ip;
        let peers: HashMap<_, _> = snapshot
            .peers
            .iter()
            .filter(|p| p.ip != own)
            .map(|p| (p.ip, p.clone()))
            .collect();
        let mut routes: Vec<_> = peers.keys().copied().collect();
        routes.sort();
        let config = json!({"state":"connected","address":own,"hostname":me.hostname,"routes":routes,"dns":dns::DNS,"zones":dns.zones,"server":profile.server()});
        // Replies are statefully permitted. Never allow another peer to initiate a flow to the phone.
        snapshot.grants.retain(|g| g.source == snapshot.self_);
        engine.apply(snapshot)?;
        Ok(Self {
            engine,
            peers,
            own,
            dns,
            config,
        })
    }
    fn outbound(&mut self, data: &[u8]) -> Option<Message> {
        let remote = self.peers.get(&Packet::parse(data)?.destination())?;
        if remote.id.len() > 127 || !self.engine.check(data, &remote.id, false) {
            return None;
        }
        let mut frame = vec![remote.id.len() as u8];
        frame.extend_from_slice(remote.id.as_bytes());
        frame.extend_from_slice(data);
        Some(Message::Binary(frame.into()))
    }
    fn incoming(
        &mut self,
        peer: &str,
        packet: &[u8],
        origin: Option<&relay_origin::Origin>,
        out: &mpsc::Sender<Vec<u8>>,
    ) {
        let Some(remote) = Packet::parse(packet).and_then(|p| self.peers.get(&p.source())) else {
            return;
        };
        if remote.id != peer
            || origin.is_some_and(|o| {
                o.ip != remote.ip
                    || o.instance != remote.instance
                    || o.fingerprint != remote.fingerprint
                    || remote.relay_origin.as_ref() != Some(&o.stamp)
            })
        {
            return;
        }
        if self.engine.check_received(packet, peer, Instant::now()) {
            let _ = out.try_send(packet.to_vec());
        }
    }
}

#[derive(Deserialize)]
struct Lease {
    snapshot: Snapshot,
    #[serde(default)]
    virtual_hosts: Vec<provider::Assignment>,
}
struct Control {
    profile: Profile,
    http: reqwest::Client,
    instance: String,
    fingerprint: String,
}
impl Control {
    async fn sync(&self, advertise: bool, health: Option<bool>) -> Result<Lease> {
        let mut request = json!({"peer_id":self.profile.peer(),"token":self.profile.token(),"instance":self.instance,"fingerprint":self.fingerprint,"pinned_relay":true,"signals":[],"acks":[],"paths":{},"stream_transport":"","lan_networks":[]});
        if advertise {
            request["virtual_host_provider"] = json!(1);
        }
        if let Some(reachable) = health {
            request["virtual_target_health"] = json!({"reachable":reachable,"age_ms":0});
        }
        let mut response = self
            .http
            .post(format!("{}/api/access/private/sync", self.profile.server()))
            .timeout(Duration::from_secs(7))
            .json(&request)
            .send()
            .await?;
        match response.status().as_u16() {
            401 | 403 => anyhow::bail!("revoked"),
            409 => anyhow::bail!("conflict"),
            200 => (),
            _ => anyhow::bail!("unavailable"),
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            ensure!(
                body.len() + chunk.len() <= 8 * 1024 * 1024,
                "oversized lease"
            );
            body.extend_from_slice(&chunk);
        }
        Ok(serde_json::from_slice::<Lease>(&body)?)
    }

    async fn socket(
        &self,
    ) -> Result<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
    > {
        let mut url = url::Url::parse(self.profile.server())?;
        url.set_scheme("wss")
            .map_err(|_| anyhow::anyhow!("scheme"))?;
        url.set_path("/api/access/private/relay");
        let mut req = url.as_str().into_client_request()?;
        let headers = req.headers_mut();
        headers.insert("x-porthub-peer", self.profile.peer().parse()?);
        headers.insert("x-porthub-instance", self.instance.parse()?);
        headers.insert("x-porthub-relay-origin", "1".parse()?);
        headers.insert(
            "authorization",
            format!("Bearer {}", self.profile.token()).parse()?,
        );
        Ok(timeout(Duration::from_secs(7), connect_async(req))
            .await??
            .0)
    }

    async fn serve(&self, io: &mut Io) -> Result<()> {
        let mut children = provider::Children::default();
        let initial = self.sync(false, None).await?;
        let mut plane = Plane::apply(&self.profile, initial.snapshot, Engine::default())?;
        let mut ws = self.socket().await?;
        ensure!(plane.engine.valid_lease(), "expired");
        while io.input.try_recv().is_ok() {}
        io.status.send_replace(plane.config.clone());
        let lan = io.lan.clone();
        let refresh = async || {
            sleep(Duration::from_secs(4)).await;
            let active = *lan.borrow();
            Ok::<_, anyhow::Error>((active, self.sync(active.is_some(), None).await?))
        };
        let mut next = Box::pin(refresh());
        let mut lookups = tokio::task::JoinSet::new();
        loop {
            let deadline = plane
                .engine
                .lease_deadline()
                .ok_or_else(|| anyhow::anyhow!("offline"))?;
            ensure!(plane.engine.valid_lease(), "expired");
            tokio::select! {
                _=tokio::time::sleep_until(deadline.into())=>anyhow::bail!("expired"),
                _=io.lan.changed()=>{children=provider::Children::default();},
                lease=&mut next=>{
                    let (active,lease)=lease?;
                    plane=Plane::apply(&self.profile,lease.snapshot,plane.engine)?;
                    if active==*io.lan.borrow() {
                        children.update(self,active,lease.virtual_hosts);
                    }
                    lookups.abort_all();
                    io.status.send_replace(plane.config.clone());
                    timeout(Duration::from_secs(2),ws.send(Message::Ping(Default::default()))).await??;
                    next=Box::pin(refresh());
                }
                received=ws.next()=>match received{
                    Some(Ok(Message::Binary(frame))) if frame.starts_with(relay_origin::MAGIC)=>{
                        for (o,packet) in relay_origin::decode(frame)?{plane.incoming(&o.peer,&packet,Some(&o),&io.output);}
                    }
                    Some(Ok(Message::Binary(frame)))=>{
                        if let Some((&len,rest))=frame.split_first(){
                            if let Some((peer,packet))=rest.split_at_checked(len as usize){
                                plane.incoming(std::str::from_utf8(peer)?,packet,None,&io.output);
                            }
                        }
                    }
                    Some(Ok(Message::Ping(_)|Message::Pong(_)))=>(),
                    _=>anyhow::bail!("offline"),
                },
                Some(res)=lookups.join_next()=>if let Ok(Some(answer))=res{let _=io.output.try_send(answer);},
                Some(packet)=io.input.recv()=>{
                    if packet.len()<20 || packet.len()>1380 || packet[12..16]!=plane.own.octets(){continue;}
                    if packet[16..20]==dns::DNS.octets(){
                        match plane.dns.query(&packet){
                            Some(dns::Action::Answer(response))=>{let _=io.output.try_send(response);}
                            Some(dns::Action::External) if lookups.len()<32=>if let Some(ip)=io.upstream {
                                lookups.spawn(external(packet,ip));
                            },
                            _=>()
                        }
                    }else if let Some(msg)=plane.outbound(&packet){
                        timeout(Duration::from_secs(2),ws.send(msg)).await??;
                    }
                }
            }
        }
    }
}

// Android forwards ordinary DNS via the underlying network. iOS sends only scoped names.
async fn external(packet: Vec<u8>, ip: IpAddr) -> Option<Vec<u8>> {
    timeout(Duration::from_secs(3), async {
        let socket = UdpSocket::bind(if ip.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" })
            .await
            .ok()?;
        socket.connect((ip, 53)).await.ok()?;
        socket.send(&packet[28..]).await.ok()?;
        let mut buf = [0; 1353];
        let len = socket.recv(&mut buf).await.ok()?;
        dns::reply(&packet, &buf[..len])
    })
    .await
    .ok()
    .flatten()
}

pub struct Io {
    pub(crate) lan: watch::Receiver<Option<Lan>>,
    pub input: mpsc::Receiver<Vec<u8>>,
    pub output: mpsc::Sender<Vec<u8>>,
    pub status: watch::Sender<Value>,
    pub upstream: Option<IpAddr>,
}
fn control(profile: Profile) -> Result<Control> {
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).map_err(|_| anyhow::anyhow!("entropy"))?;
    let control = Control {
        profile,
        http: client().map_err(|_| anyhow::anyhow!("http"))?,
        instance: format!("{:032x}", u128::from_be_bytes(random)),
        // A fresh certificate fingerprint identifies this relay session. No ICE candidates are offered.
        fingerprint: Sha256::digest(
            rcgen::generate_simple_self_signed(vec!["private.porthub.invalid".into()])?
                .cert
                .der(),
        )
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":"),
    };
    Ok(control)
}

pub async fn run(profile: Profile, mut io: Io) -> Result<()> {
    let control = control(profile)?;
    loop {
        let err = control
            .serve(&mut io)
            .await
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        if err == "revoked" {
            io.status
                .send_replace(json!({"state":"revoked","error":"revoked"}));
            return Ok(());
        }
        io.status.send_replace(
            json!({"state":"reconnecting","error":if err=="conflict"{"conflict"}else{"offline"}}),
        );
        sleep(Duration::from_secs(3)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> Plane {
        let workspace = "a".repeat(24);
        let id = format!("{workspace}:{}", "b".repeat(24));
        let profile=Profile::decode(json!({"workspace":workspace,"peer_id":id,"token":"x".repeat(48),"server":"https://gateway.example"}).to_string().as_bytes()).unwrap();
        let snapshot=serde_json::from_value(json!({"workspace":workspace,"self":id,"revision":1,"expires_at":chrono::Utc::now()+chrono::Duration::seconds(15),
        "peers":[{"id":id,"ip":"10.203.0.2","hostname":"phone.phub","instance":"a","fingerprint":"fp"},
        {"id":"virtual","ip":"10.203.0.3","hostname":"virtual.phub","aliases":["edge.phub"],"instance":"b","fingerprint":"fp"}],
        "grants":[{"source":id,"destination":"virtual","protocol":"udp","ports":[{"start":9000,"end":9000}]},
        {"source":"virtual","destination":id,"protocol":"any","ports":[]}]})).unwrap();
        Plane::apply(&profile, snapshot, Engine::default()).unwrap()
    }
    fn packet(port: u16) -> Vec<u8> {
        let mut data = vec![
            0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 10, 203, 0, 2, 10, 203, 0, 3, 50, 10, 0, 0,
            0, 8, 0, 0,
        ];
        data[22..24].copy_from_slice(&port.to_be_bytes());
        let sum = data[..20]
            .chunks_exact(2)
            .map(|x| u16::from_be_bytes([x[0], x[1]]) as u32)
            .sum::<u32>();
        data[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        data
    }
    #[test]
    fn restrict_routes_and_traffic() {
        let mut plane = fixture();
        assert_eq!(plane.config["routes"], json!(["10.203.0.3"]));
        assert!(plane.outbound(&packet(22)).is_none());
        let mut reply = packet(9000);
        reply[12..20].rotate_left(4);
        reply[20..24].rotate_left(2);
        let (tx, mut rx) = mpsc::channel(2);
        plane.incoming("virtual", &reply, None, &tx);
        assert!(rx.try_recv().is_err());
        assert!(plane.outbound(&packet(9000)).is_some());
        plane.incoming("virtual", &reply, None, &tx);
        assert_eq!(rx.try_recv().unwrap(), reply);
        plane.engine.revoke();
        assert!(plane.outbound(&packet(9000)).is_none());
    }
    #[test]
    fn virtual_alias_and_unknown_private_names_stay_local() {
        use hickory_proto::op::Message;
        let plane = fixture();
        for (name, count) in [
            ("edge.phub", 1),
            ("virtual.phub", 1),
            ("missing.phub", 0),
            ("example.org", 2),
        ] {
            let mut p = packet(53);
            p.extend_from_slice(&[0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
            for label in name.split('.') {
                p.push(label.len() as u8);
                p.extend_from_slice(label.as_bytes());
            }
            p.extend_from_slice(&[0, 0, 1, 0, 1]);
            p[25] = (p.len() - 20) as u8;
            match plane.dns.query(&p).unwrap() {
                dns::Action::External => assert_eq!(count, 2),
                dns::Action::Answer(a) => {
                    assert!(Packet::parse(&a).is_some());
                    let msg = Message::from_vec(&a[28..]).unwrap();
                    assert_eq!(msg.answers.len(), count);
                }
            }
        }
    }
}
