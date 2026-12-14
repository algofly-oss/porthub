//! Resolve a provider's explicit routed private subnet for an assigned virtual host.
use super::*;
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

async fn lookup(ip: &Path, target: Ipv4Addr, pinned: Option<(Ipv4Addr, &str)>) -> Result<Route> {
    let mut command = Command::new(ip);
    command
        .kill_on_drop(true)
        .args(["-j", "-4", "route", "get"]);
    if pinned.is_some() {
        command.arg("fibmatch");
    }
    command.arg(target.to_string());
    if let Some((source, device)) = pinned {
        command.arg("from").arg(source.to_string()).args(["oif", device]);
    }
    let output = tokio::time::timeout(
        Duration::from_secs(1),
        command.output(),
    )
    .await??;
    ensure!(
        output.status.success() && output.stdout.len() <= 16_384,
        "Private route lookup failed"
    );
    let [route]: [Route; 1] =
        serde_json::from_slice(&output.stdout).context("Missing unique private route")?;
    ensure!(
        route.is_unicast(),
        "Private route is not an active unicast path"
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
    address.nl_groups = (libc::RTMGRP_IPV4_ROUTE | libc::RTMGRP_IPV4_RULE | libc::RTMGRP_LINK | libc::RTMGRP_IPV4_IFADDR) as _;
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
    pub(super) async fn routed(target: Ipv4Addr, sources: &[SocketAddr]) -> Result<Self> {
        ensure!(target.is_private(), "Invalid routed private endpoint");
        let ip = ["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "/bin/ip"]
            .into_iter()
            .map(Path::new)
            .find(|p| p.is_file())
            .context("Linux route lookup is unavailable")?;
        let permit = watch_routes()?;
        let resolved = lookup(ip, target, None).await?;
        let source = resolved
            .prefsrc
            .context("Missing selected private source address")?;
        // Match the source and interface binding used by the actual socket.
        let route = lookup(ip, target, Some((source, &resolved.dev))).await?;
        ensure!(
            resolved.dst == target.to_string()
                && private_prefix(&route.dst, target)
                && resolved.dev == route.dev
                && resolved.gateway == route.gateway
                && resolved.gateway != target,
            "No explicit private route for the assigned virtual host"
        );
        ensure!(
            sources.iter().any(|s| s.ip() == source),
            "Private route does not use a provider underlay source"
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
        ensure!(permit.valid(), "Private route changed during resolution");
        lan.route = Some(permit);
        Ok(lan)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    #[ignore = "requires the isolated routed virtual-host SSH test network"]
    async fn provider_reaches_only_the_explicit_private_path() -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let target = "192.168.72.2".parse()?;
        let sources = ["192.168.71.2:0".parse()?];
        assert!(Lan::direct(target, &sources)?.is_none());
        let path = Lan::assigned(target, &sources).await;
        if std::env::var("PORTHUB_TEST_PRIVATE_ROUTE").as_deref() == Ok("deny") {
            assert!(path.is_err());
        } else {
            let lan = path?;
            let mut socket = lan.tcp(2222).await?;
            let permit = lan.route_guard().context("missing route guard")?;
            assert!(permit.valid());
            let mut banner = [0u8; 17];
            socket.read_exact(&mut banner).await?;
            assert_eq!(&banner, b"SSH-2.0-fixture\r\n");
            assert!(
                Lan::assigned(target, &["192.168.88.25:0".parse()?])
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
    #[ignore = "requires scripts/test_virtual_ssh_routed_linux.sh in an isolated network namespace"]
    async fn assigned_virtual_host_uses_tcp_and_udp_until_route_withdrawal() -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let target = "192.168.72.2".parse()?;
        let sources = ["192.168.71.2:0".parse()?];
        let resolved = Lan::assigned(target, &sources).await;
        if std::env::var("PORTHUB_TEST_PRIVATE_ROUTE").as_deref() == Ok("deny") {
            assert!(resolved.is_err(), "a default route alone must not admit a target");
            return Ok(());
        }

        let lan = resolved?;
        let route = lan.route_guard().context("missing routed path")?;
        let mut web = lan.tcp(8080).await?;
        web.write_all(b"GET / HTTP/1.0\r\n\r\n").await?;
        let mut header = [0; 12];
        web.read_exact(&mut header).await?;
        assert_eq!(&header, b"HTTP/1.0 200");
        let udp = lan.udp(8080).await?;
        udp.send(b"ping").await?;
        let mut pong = [0; 4];
        let len = tokio::time::timeout(Duration::from_secs(2), udp.recv(&mut pong)).await??;
        assert_eq!(&pong[..len], b"pong");
        assert!(route.valid());
        web.write_all(b"!").await?;
        tokio::time::timeout(Duration::from_secs(3), async {
            while route.valid() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }).await?;
        assert!(!lan.current(&sources));
        assert!(lan.tcp(8080).await.is_err());
        assert!(lan.udp(8080).await.is_err());
        Ok(())
    }

    #[test]
    fn uses_only_explicit_private_unicast_subnets() {
        let target = "192.168.72.2".parse().unwrap();
        for valid in ["192.168.72.0/24", "192.168.0.0/16", "192.168.72.2"] {
            assert!(private_prefix(valid, target));
        }
        for deny in [
            "default",
            "0.0.0.0/0",
            "10.0.0.0/7",
            "192.168.73.0/24",
            "192.168.72.1/24",
            "bad",
        ] {
            assert!(!private_prefix(deny, target));
        }
        assert!(!private_prefix(
            "192.168.72.0/24",
            "192.168.72.255".parse().unwrap()
        ));
    }
}
