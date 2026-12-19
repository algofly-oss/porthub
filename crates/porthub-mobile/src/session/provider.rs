//! Each approved Wi-Fi target runs as a separate, inbound-only ACL principal.
//! No raw forwarding, listener, subnet route or persistent LAN permission.
use super::*;
use bytes::Bytes;
use porthub_network::tcp_stream::{
    self,
    datagram::{udp_frame, udp_payload},
    Flow,
};
use std::net::SocketAddr;
use tokio::{
    net::{TcpSocket, TcpStream},
    task::JoinSet,
};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
pub(crate) struct Lan {
    handle: u64,
    address: Ipv4Addr,
    prefix: u8,
}

impl Lan {
    fn allows(self, target: Ipv4Addr) -> bool {
        if self.handle == 0
            || !(8..=30).contains(&self.prefix)
            || !self.address.is_private()
            || !target.is_private()
            || self.address == target
        {
            return false;
        }
        let mask = u32::MAX << (32 - self.prefix);
        let ip = u32::from(target);
        ip & mask == u32::from(self.address) & mask && ip & !mask != 0 && ip & !mask != !mask
    }
    #[cfg(not(test))]
    fn socket_ip(ip: Ipv4Addr) -> Ipv4Addr {
        ip
    }

    // Unit tests must never contact LAN devices.
    #[cfg(test)]
    fn socket_ip(_: Ipv4Addr) -> Ipv4Addr {
        Ipv4Addr::LOCALHOST
    }

    #[cfg(test)]
    fn pin<T>(self, _: &T) -> Result<()> {
        Ok(())
    }

    #[cfg(all(not(test), target_os = "android"))]
    fn pin(self, socket: &impl std::os::fd::AsRawFd) -> Result<()> {
        #[link(name = "android")]
        unsafe extern "C" {
            fn android_setsocknetwork(network: u64, fd: i32) -> i32;
        }
        // The socket owns this live descriptor throughout the synchronous NDK call.
        if unsafe { android_setsocknetwork(self.handle, socket.as_raw_fd()) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(())
    }
    #[cfg(all(not(test), not(target_os = "android")))]
    fn pin<T>(self, _: &T) -> Result<()> {
        anyhow::bail!("Wi-Fi binding unavailable")
    }
    async fn tcp(self, target: Ipv4Addr, port: u16) -> Result<TcpStream> {
        ensure!(self.allows(target));
        let sock = TcpSocket::new_v4()?;
        self.pin(&sock)?;
        sock.bind(SocketAddr::new(Self::socket_ip(self.address).into(), 0))?;
        let stream = timeout(
            Duration::from_secs(4),
            sock.connect((Self::socket_ip(target), port).into()),
        )
        .await??;
        stream.set_nodelay(true)?;
        Ok(stream)
    }
}

#[derive(Deserialize, PartialEq, Eq)]
pub(super) struct Assignment {
    peer_id: String,
    target_ip: Ipv4Addr,
    token: String,
}
impl Drop for Assignment {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.token.zeroize();
    }
}

#[derive(Default)]
pub(super) struct Children {
    active: HashMap<String, (Assignment, JoinSet<()>)>,
}
impl Children {
    pub(super) fn update(
        &mut self,
        parent: &Control,
        lan: Option<Lan>,
        assignments: Vec<Assignment>,
    ) {
        let Some(lan) = lan else {
            self.active.clear();
            return;
        };
        self.active.retain(|_, (assignment, session)| {
            assignments.contains(assignment) && session.try_join_next().is_none()
        });
        for a in assignments {
            if self.active.len() >= 4
                || !lan.allows(a.target_ip)
                || a.peer_id == parent.profile.peer()
                || self.active.contains_key(&a.peer_id)
            {
                continue;
            }
            let Ok(profile) = parent.profile.child(&a.peer_id, &a.token) else {
                continue;
            };
            let Ok(child) = control(profile) else {
                continue;
            };
            let target = a.target_ip;
            let mut tasks = JoinSet::new();
            tasks.spawn(async move {
                let _ = serve(child, lan, target).await;
            });
            self.active.insert(a.peer_id.clone(), (a, tasks));
        }
    }
}

fn policy(mut s: Snapshot, profile: &Profile) -> Result<(Snapshot, Vec<u8>)> {
    ensure!(
        s.self_ == profile.peer()
            && s.workspace == profile.workspace()
            && s.sparse.is_none()
            && s.pair_acl.is_none()
    );
    s.grants
        .retain(|g| g.destination == s.self_ && g.source != s.self_);
    s.exit_routes.clear();
    // Drop all open sockets on grant or sender identity changes. Ignore timestamps
    // and sync counters, which change every lease renewal.
    let senders: std::collections::HashSet<_> =
        s.grants.iter().map(|g| g.source.as_str()).collect();
    let mut peers: Vec<_> = s
        .peers
        .iter()
        .filter(|p| senders.contains(p.id.as_str()))
        .map(|p| (&p.id, p.ip, &p.instance, &p.fingerprint, &p.relay_origin))
        .collect();
    peers.sort_unstable();
    let own = s
        .peers
        .iter()
        .find(|p| p.id == s.self_)
        .ok_or_else(|| anyhow::anyhow!("missing virtual identity"))?;
    let mut grants = s
        .grants
        .iter()
        .map(serde_json::to_vec)
        .collect::<Result<Vec<_>, _>>()?;
    grants.sort_unstable();
    let key = serde_json::to_vec(&(own.ip, grants, peers))?;
    Ok((s, key))
}

async fn serve(child: Control, lan: Lan, target: Ipv4Addr) -> Result<()> {
    let initial = child.sync(false, None).await?.snapshot;
    let ws = child.socket().await?;
    relay(child, lan, target, initial, ws).await
}

async fn relay<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    child: Control,
    lan: Lan,
    target: Ipv4Addr,
    initial: Snapshot,
    mut ws: tokio_tungstenite::WebSocketStream<S>,
) -> Result<()> {
    let (initial, key) = policy(initial, &child.profile)?;
    let peers: HashMap<_, _> = initial.peers.iter().map(|p| (p.ip, p.clone())).collect();
    let mut engine = Engine::default();
    engine.apply(initial)?;

    let (stack, mut tcp, runner) = tcp_stream::stack()?;
    let mut jobs = JoinSet::new();
    jobs.spawn(async move {
        let _ = runner.run(CancellationToken::new()).await;
    });
    let (tx, mut udp) = mpsc::channel::<Bytes>(32);
    let mut datagrams = HashMap::<Flow, mpsc::Sender<Bytes>>::new();
    let refresh = async || {
        sleep(Duration::from_secs(4)).await;
        let reachable = match timeout(Duration::from_secs(1), lan.tcp(target, 443)).await {
            Ok(Ok(_)) => true,
            Ok(Err(e)) => e
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::ConnectionRefused),
            _ => false,
        };
        child.sync(false, Some(reachable)).await
    };
    let mut next = Box::pin(refresh());
    loop {
        ensure!(engine.valid_lease());
        let deadline = engine.lease_deadline().unwrap();
        tokio::select! {

            _=tokio::time::sleep_until(deadline.into())=>anyhow::bail!("expired"),
            lease=&mut next=>{
                let (s,current)=policy(lease?.snapshot,&child.profile)?;
                ensure!(key==current);
                engine.apply(s)?;
                datagrams.retain(|_,v|!v.is_closed());
                next=Box::pin(refresh());
            }
            Some(_)=jobs.join_next()=>{},
            msg=ws.next()=>match msg{
                Some(Ok(Message::Binary(frame))) if frame.starts_with(relay_origin::MAGIC)=>{
                    for (origin,data) in relay_origin::decode(frame)?{
                        let Some(packet)=Packet::parse(&data) else {continue};
                        let Some(p)=peers.get(&packet.source()) else {continue};
                        if p.id!=origin.peer || p.ip!=origin.ip || p.instance!=origin.instance ||
                            p.fingerprint!=origin.fingerprint || p.relay_origin.as_ref()!=Some(&origin.stamp) ||
                            !engine.check_received(&data,&p.id,Instant::now()){continue}
                        let opening=packet.opening_sequence().is_some();
                        let data=Bytes::copy_from_slice(&data);
                        if let Some(flow)=Flow::from_packet(&data){
                            if stack.owns(flow){let _=stack.packet(data);}
                            else if opening && jobs.len()<33 {
                                let stack=stack.clone();
                                jobs.spawn(async move {
                                    if let Ok(Ok((flow,mut client)))=timeout(Duration::from_secs(10),stack.accept_syn(data)).await {
                                        if let Ok(mut upstream)=lan.tcp(target,flow.destination.port()).await {
                                            let _=tokio::io::copy_bidirectional(&mut client,&mut upstream).await;
                                        }
                                        let _=stack.close(flow).await;
                                    }
                                });
                            }
                        }else if let Some((flow,payload))=udp_payload(&data){
                            if let Some(queue)=datagrams.get(&flow).filter(|q|!q.is_closed()){let _=queue.try_send(payload);}
                            else if jobs.len()<33 && datagrams.len()<32 {
                                let (send,recv)=mpsc::channel(8);
                                let _=send.try_send(payload);
                                datagrams.insert(flow,send);
                                let replies=tx.clone();
                                jobs.spawn(async move{let _=forward_udp(lan,target,flow,recv,replies).await;});
                            }
                        }
                    }
                }
                Some(Ok(Message::Ping(_)|Message::Pong(_)))=>{},
                Some(Ok(Message::Binary(_)))=>{},
                _=>anyhow::bail!("relay disconnected")
            },
            outgoing=async {tokio::select!{p=tcp.recv()=>p,p=udp.recv()=>p}}=>{
                let Some(data)=outgoing else {break};
                let Some(peer)=Packet::parse(&data).and_then(|pkt|peers.get(&pkt.destination())) else {continue};
                if peer.id.len()>127 || !engine.check(&data,&peer.id,false){continue}
                let mut frame=vec![peer.id.len() as u8];
                frame.extend_from_slice(peer.id.as_bytes());
                frame.extend_from_slice(&data);
                tokio::time::timeout_at(deadline.into(),ws.send(Message::Binary(frame.into()))).await??;
            }
        }
    }
    Ok(())
}

async fn forward_udp(
    lan: Lan,
    target: Ipv4Addr,
    flow: Flow,
    mut input: mpsc::Receiver<Bytes>,
    tx: mpsc::Sender<Bytes>,
) -> Result<()> {
    ensure!(lan.allows(target));
    let sock = UdpSocket::bind((Lan::socket_ip(lan.address), 0)).await?;
    lan.pin(&sock)?;
    sock.connect((Lan::socket_ip(target), flow.destination.port()))
        .await?;
    let mut data = [0; 1353];
    loop {
        tokio::select! {
            _=sleep(Duration::from_secs(20))=>break,
            msg=input.recv()=>{let Some(body)=msg else{break};sock.send(&body).await?;}
            n=sock.recv(&mut data)=>{let n=n?;if n<1353{let _=tx.try_send(udp_frame(flow.reverse(),&data[..n]));}}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn virtual_host_cannot_initiate_or_use_ungranted_ports() {
        let workspace = "a".repeat(24);
        let id = format!("{workspace}:{}", "b".repeat(24));
        let profile=Profile::decode(json!({"workspace":workspace,"peer_id":id,"token":"x".repeat(48),"server":"https://gateway.example"}).to_string().as_bytes()).unwrap();
        assert!(profile.child(&id, &"y".repeat(44)).is_err());
        assert!(profile
            .child(
                &format!("{}:{}", "c".repeat(24), "d".repeat(24)),
                &"z".repeat(44)
            )
            .is_err());
        let snapshot:Snapshot=serde_json::from_value(json!({"workspace":workspace,"self":id,"revision":1,"expires_at":chrono::Utc::now()+chrono::Duration::seconds(15),
        "peers":[{"id":id,"ip":"10.203.0.2","hostname":"device.phub","instance":"a","fingerprint":"fp"},
        {"id":"other","ip":"10.203.0.3","hostname":"peer.phub","instance":"b","fingerprint":"fp"}],
        "grants":[{"source":"other","destination":id,"protocol":"udp","ports":[{"start":9000,"end":9000}]},
        {"source":id,"destination":"other","protocol":"any","ports":[]}]})).unwrap();
        let (s, key) = policy(snapshot, &profile).unwrap();
        let mut next = s.clone();
        next.peers[0].relay_origin = Some("e".repeat(32));
        assert_eq!(policy(next.clone(), &profile).unwrap().1, key);
        next.peers[1].relay_origin = Some("f".repeat(32));
        assert_ne!(policy(next, &profile).unwrap().1, key);
        let mut engine = Engine::default();
        engine.apply(s).unwrap();
        let mut flow = Flow {
            source: "10.203.0.3:31010".parse().unwrap(),
            destination: "10.203.0.2:9000".parse().unwrap(),
        };
        assert!(!engine.check(&udp_frame(flow.reverse(), b"unsolicited"), "other", false));
        assert!(engine.check(&udp_frame(flow, b"query"), "other", true));
        assert!(engine.check(&udp_frame(flow.reverse(), b"reply"), "other", false));
        flow.destination.set_port(9001);
        assert!(!engine.check(&udp_frame(flow, b"deny"), "other", true));
    }

    #[test]
    fn wifi_is_strictly_local() {
        let lan = Lan {
            address: "192.168.0.24".parse().unwrap(),
            prefix: 24,
            handle: 123,
        };
        assert!(lan.allows("192.168.0.9".parse().unwrap()));
        for address in [
            "192.168.0.24",
            "192.168.0.0",
            "192.168.0.255",
            "192.168.1.42",
            "127.0.0.1",
            "169.254.169.254",
            "8.8.8.8",
        ] {
            assert!(!lan.allows(address.parse().unwrap()));
        }
        for prefix in [0, 7, 31, 32, 255] {
            assert!(!Lan { prefix, ..lan }.allows("192.168.0.9".parse().unwrap()));
        }
    }
}

#[cfg(test)]
mod relay_tests;
