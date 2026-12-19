use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_tungstenite::{tungstenite::protocol::Role, WebSocketStream};

#[tokio::test]
async fn authenticated_tcp_udp_and_denial() -> Result<()> {
    timeout(Duration::from_secs(3), exercise()).await?
}

async fn exercise() -> Result<()> {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let port = listener.local_addr()?.port();
    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).await?;
    let workspace = "a".repeat(24);
    let id = format!("{workspace}:{}", "b".repeat(24));
    let profile=Profile::decode(json!({"workspace":workspace,"peer_id":id,"token":"x".repeat(48),"server":"https://gateway.example"}).to_string().as_bytes()).unwrap();
    let origin = relay_origin::Origin {
        peer: "other".into(),
        ip: "10.203.0.3".parse()?,
        instance: "b".into(),
        fingerprint: "fp".into(),
        stamp: "d".repeat(32),
    };
    let snapshot: Snapshot = serde_json::from_value(json!({
        "workspace":workspace,"self":id,"revision":1,"expires_at":chrono::Utc::now()+chrono::Duration::seconds(15),
        "peers":[{"id":id,"ip":"10.203.0.2","hostname":"device.phub","instance":"a","fingerprint":"fp"},
                 {"id":"other","ip":origin.ip,"hostname":"peer.phub","instance":"b","fingerprint":"fp","relay_origin":origin.stamp}],
        "grants":[{"source":"other","destination":id,"protocol":"tcp","ports":[{"start":port,"end":port}]},
                  {"source":"other","destination":id,"protocol":"udp","ports":[{"start":port,"end":port}]}]
    }))?;
    let lan = Lan {
        handle: 1,
        address: "192.168.99.2".parse()?,
        prefix: 24,
    };
    let (a, b) = tokio::io::duplex(65536);
    let client = WebSocketStream::from_raw_socket(a, Role::Client, None).await;
    let mut server = WebSocketStream::from_raw_socket(b, Role::Server, None).await;
    let job = tokio::spawn(relay(
        control(profile)?,
        lan,
        "192.168.99.3".parse()?,
        snapshot,
        client,
    ));
    let flow = Flow {
        source: "10.203.0.3:30201".parse()?,
        destination: format!("10.203.0.2:{port}").parse()?,
    };
    let frame = |who: relay_origin::Origin, payload| {
        Message::Binary(relay_origin::encode(&[(who.into(), payload)]).unwrap())
    };
    let mut stale = origin.clone();
    stale.stamp = "f".repeat(32);
    server.send(frame(stale, udp_frame(flow, b"deny"))).await?;
    let mut bytes = [0; 16];
    assert!(
        timeout(Duration::from_millis(60), udp.recv_from(&mut bytes))
            .await
            .is_err()
    );
    server
        .send(frame(origin.clone(), udp_frame(flow, b"query")))
        .await?;
    let (n, from) = udp.recv_from(&mut bytes).await?;
    assert_eq!(&bytes[..n], b"query");
    udp.send_to(b"answer", from).await?;
    let reply = server.next().await.unwrap()?.into_data();
    assert_eq!(&reply[..6], b"\x05other");
    assert_eq!(
        udp_payload(&reply.slice(6..)),
        Some((flow.reverse(), Bytes::from_static(b"answer")))
    );
    let (stack, mut packets, runner) = tcp_stream::stack()?;
    let cancel = CancellationToken::new();
    let worker = tokio::spawn(runner.run(cancel.clone()));
    let connection = async {
        let mut socket = stack.connect(flow).await?;
        socket.write_all(b"hello").await?;
        let (mut upstream, _) = listener.accept().await?;
        upstream.read_exact(&mut bytes[..5]).await?;
        assert_eq!(&bytes[..5], b"hello");
        upstream.write_all(b"world").await?;
        socket.read_exact(&mut bytes[..5]).await?;
        assert_eq!(&bytes[..5], b"world");
        Ok::<_, anyhow::Error>(())
    };
    tokio::pin!(connection);
    loop {
        tokio::select! {
            result=&mut connection=>{result?;break},
            Some(packet)=packets.recv()=>server.send(frame(origin.clone(),packet)).await?,
            Some(packet)=server.next()=>stack.packet(packet?.into_data().slice(6..))?,
        }
    }
    job.abort();
    cancel.cancel();
    worker.await??;
    Ok(())
}
