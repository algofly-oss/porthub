use super::{bind_address, destination};
use anyhow::{ensure, Context, Result};
use std::net::{Ipv4Addr, SocketAddr};

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Endpoint {
    pub peer: Option<String>,
    pub address: SocketAddr,
}

impl Endpoint {
    pub fn parse(value: &str) -> Result<Self> {
        let (peer, address) = match value.split_once('/') {
            Some((peer, address)) => {
                let (peer, _) = destination(&format!("{peer}:1")).context("Invalid peer name")?;
                ensure!(
                    bind_address(&peer).is_err(),
                    "Use a registered peer name before '/'"
                );
                let (host, port) = destination(address)?;
                (Some(peer), SocketAddr::new(bind_address(&host)?, port))
            }
            None => {
                let (host, port) = destination(value)?;
                match bind_address(&host) {
                    Ok(ip) => (None, SocketAddr::new(ip, port)),
                    Err(_) => (
                        Some(host),
                        SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port),
                    ),
                }
            }
        };
        Ok(Self { peer, address })
    }
}

pub(super) fn pair(listen: &str, connect: &str) -> Result<(Endpoint, Endpoint)> {
    let listen = Endpoint::parse(listen).context("Invalid listening endpoint")?;
    let connect = Endpoint::parse(connect).context("Invalid destination endpoint")?;
    ensure!(
        listen.peer.is_some() != connect.peer.is_some(),
        "Use one local address and one registered peer"
    );
    ensure!(
        !connect.address.ip().is_unspecified(),
        "A wildcard address is only valid for the listening endpoint"
    );
    Ok((listen, connect))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_both_directions_without_guessing_the_peer_interface() -> Result<()> {
        let (listen, connect) = pair("localhost:1455", "condor:1455")?;
        assert_eq!(listen.peer, None);
        assert_eq!(connect.peer.as_deref(), Some("condor"));
        assert_eq!(connect.address, "127.0.0.1:1455".parse::<SocketAddr>()?);

        let (listen, connect) = pair("condor/0.0.0.0:1455", "localhost:8080")?;
        assert_eq!(listen.peer.as_deref(), Some("condor"));
        assert_eq!(listen.address, "0.0.0.0:1455".parse::<SocketAddr>()?);
        assert_eq!(connect.address, "127.0.0.1:8080".parse::<SocketAddr>()?);

        let (_, connect) = pair("0.0.0.0:8080", "condor/[2001:db8::1]:443")?;
        assert_eq!(connect.address, "[2001:db8::1]:443".parse::<SocketAddr>()?);
        assert!(pair("localhost:8080", "condor/0.0.0.0:443").is_err());
        assert!(pair("localhost:8080", "localhost:443").is_err());
        Ok(())
    }
}
