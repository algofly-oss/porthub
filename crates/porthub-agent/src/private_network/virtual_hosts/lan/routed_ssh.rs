//! Resolve a provider's explicit routed private subnet for one assigned SSH endpoint.
use super::*;
use porthub_mesh::udp::SendPermit;
use serde::Deserialize;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::{path::Path, time::Duration};
use tokio::process::Command;

#[derive(Deserialize)]
struct Route {
    dst: String,
    gateway: Ipv4Addr,
    dev: String,
    prefsrc: Option<Ipv4Addr>,
    #[serde(default, rename = "type")]
    kind: Option<String>,
    #[serde(default)]
    flags: Vec<String>,
}

impl Route {
    fn is_unicast(&self) -> bool {
        self.kind.as_deref().unwrap_or("unicast") == "unicast" && self.flags.is_empty()
    }
}

fn private_prefix(prefix: &str, target: Ipv4Addr) -> bool {
    let (net, bits) = prefix.split_once('/').unwrap_or((prefix, "32"));
    let (Ok(network), Ok(bits)) = (net.parse::<Ipv4Addr>(), bits.parse::<u8>()) else {
        return false;
    };
    if bits == 0 || bits > 32 {
        return false;
    }
    let host_mask = !(u32::MAX << (32 - bits));
    let net = u32::from(network);
    let address = u32::from(target);
    net & host_mask == 0
        && address & !host_mask == net
        && network.is_private()
        && Ipv4Addr::from(net | host_mask).is_private()
        && (bits >= 31 || (address != net && address != net | host_mask))
}

async fn lookup(ip: &Path, target: Ipv4Addr, fib: bool) -> Result<Route> {
    let mut command = Command::new(ip);
    command
        .kill_on_drop(true)
        .args(["-j", "-4", "route", "get"]);
    if fib {
        command.arg("fibmatch");
    }
    let output = tokio::time::timeout(
        Duration::from_secs(1),
        command.arg(target.to_string()).output(),
    )
    .await??;
    ensure!(
        output.status.success() && output.stdout.len() <= 16_384,
        "SSH route lookup failed"
    );
    let [route]: [Route; 1] =
        serde_json::from_slice(&output.stdout).context("Missing unique routed SSH path")?;
    ensure!(
        route.is_unicast(),
        "SSH route is not an active unicast path"
    );
    Ok(route)
}

// Keep the approved kernel route valid for the life of the connection. A routing
// table change revokes this dial so reconnection resolves the path again.
fn watch_routes() -> Result<SendPermit> {
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut address: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    address.nl_family = libc::AF_NETLINK as _;
    address.nl_groups = (libc::RTMGRP_IPV4_ROUTE | libc::RTMGRP_IPV4_RULE) as _;
    let result = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            std::ptr::from_ref(&address).cast(),
            std::mem::size_of_val(&address) as _,
        )
    };
    if result < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(SendPermit::new(move || {
        let mut event = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        unsafe { libc::poll(&mut event, 1, 0) == 0 }
    }))
}

impl Lan {
    pub(in super::super) async fn routed_ssh(
        target: Ipv4Addr,
        sources: &[SocketAddr],
        port: u16,
    ) -> Result<(tokio::net::TcpStream, SendPermit)> {
        ensure!(port != 0, "Invalid routed SSH port");
        let (lan, permit) = Self::explicit_private_route(target, sources).await?;
        let stream = lan.connect_tcp(port, false).await?;
        ensure!(permit.valid(), "Private route changed while dialing");
        Ok((stream, permit))
    }

    pub(super) async fn explicit_private_route(
        target: Ipv4Addr,
        sources: &[SocketAddr],
    ) -> Result<(Self, SendPermit)> {
        ensure!(target.is_private(), "Invalid routed private endpoint");
        let ip = ["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip"]
            .into_iter()
            .map(Path::new)
            .find(|p| p.is_file())
            .context("Linux route lookup is unavailable")?;
        let permit = watch_routes()?;
        let (resolved, route) =
            tokio::try_join!(lookup(ip, target, false), lookup(ip, target, true))?;
        let source = resolved
            .prefsrc
            .context("Missing selected SSH source address")?;
        ensure!(
            resolved.dst == target.to_string()
                && private_prefix(&route.dst, target)
                && resolved.dev == route.dev
                && resolved.gateway == route.gateway
                && resolved.gateway != target,
            "No explicit private route for the assigned SSH target"
        );
        ensure!(
            sources.iter().any(|s| s.ip() == source),
            "SSH route does not use a provider underlay source"
        );
        let interfaces: Vec<_> = getifaddrs::getifaddrs()?.collect();
        ensure!(
            !interfaces
                .iter()
                .any(|i| i.address.ip_addr() == Some(target.into())),
            "Virtual host target belongs to this provider"
        );
        // Resolve the next hop on the trusted interface as an ordinary directly attached host.
        let mut lan = Self::find(route.gateway, sources)?;
        ensure!(
            lan.name == route.dev && lan.address == source,
            "Private route next hop uses an unexpected interface"
        );
        lan.target = target;
        ensure!(permit.valid(), "SSH route changed during resolution");
        Ok((lan, permit))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    #[ignore = "requires the isolated routed virtual-host SSH test network"]
    async fn provider_reaches_only_the_explicit_private_path() -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let target = "10.66.185.22".parse()?;
        let sources = ["10.65.8.82:0".parse()?];
        assert!(Lan::direct(target, &sources)?.is_none());
        let stream = Lan::routed_ssh(target, &sources, 2222).await;
        if std::env::var("PORTHUB_TEST_PRIVATE_ROUTE").as_deref() == Ok("deny") {
            assert!(stream.is_err());
        } else {
            let (mut socket, permit) = stream?;
            assert!(permit.valid());
            let mut banner = [0u8; 17];
            socket.read_exact(&mut banner).await?;
            assert_eq!(&banner, b"SSH-2.0-fixture\r\n");
            assert!(
                Lan::routed_ssh(target, &["192.168.88.25:0".parse()?], 2222)
                    .await
                    .is_err()
            );
            socket.write_all(b"!").await?;
            tokio::time::timeout(Duration::from_secs(3), async {
                while permit.valid() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .context("a withdrawn route must cancel its existing SSH permit")?;
        }
        Ok(())
    }
    #[tokio::test]
    #[ignore = "requires the isolated routed virtual-host TCP test network"]
    async fn configured_web_port_uses_the_explicit_private_route() -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let target = "10.66.185.22".parse()?;
        let sources = ["10.65.8.82:0".parse()?];
        let lan = Lan::assigned(target, &sources).await;
        if std::env::var("PORTHUB_TEST_PRIVATE_ROUTE").as_deref() == Ok("deny") {
            assert!(lan.is_err());
            return Ok(());
        }
        let lan = lan?;
        assert!(lan.current(&sources));
        assert!(lan.tcp(22).await.is_err());
        assert!(lan.udp(5174).await.is_err());
        let mut stream = lan.tcp(5174).await?;
        stream.write_all(b"GET / HTTP/1.0\r\n\r\n").await?;
        let mut header = [0; 12];
        stream.read_exact(&mut header).await?;
        assert!(matches!(&header, b"HTTP/1.0 200" | b"HTTP/1.1 200"));
        Ok(())
    }

    #[test]
    fn uses_only_explicit_private_unicast_subnets() {
        let target = "10.66.185.22".parse().unwrap();
        for valid in ["10.66.185.0/24", "10.0.0.0/8", "10.66.185.22"] {
            assert!(private_prefix(valid, target));
        }
        for deny in [
            "default",
            "0.0.0.0/0",
            "10.0.0.0/7",
            "10.66.184.0/24",
            "10.66.185.1/24",
            "bad",
        ] {
            assert!(!private_prefix(deny, target));
        }
        assert!(!private_prefix(
            "10.66.185.0/24",
            "10.66.185.255".parse().unwrap()
        ));
    }
}
