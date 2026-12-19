//! Validated IPv4 datagrams for private virtual host sockets.
use super::Flow;
use bytes::Bytes;
use smoltcp::wire::{IpProtocol, Ipv4Packet, UdpPacket};
use std::net::SocketAddrV4;

pub fn udp_payload(bytes: &Bytes) -> Option<(Flow, Bytes)> {
    let ip = Ipv4Packet::new_checked(bytes.as_ref()).ok()?;
    if ip.next_header() != IpProtocol::Udp
        || ip.total_len() as usize != bytes.len()
        || !ip.verify_checksum()
        || ip.more_frags()
        || ip.frag_offset() != 0
    {
        return None;
    }
    let udp = UdpPacket::new_checked(ip.payload()).ok()?;
    let src = ip.src_addr();
    let dst = ip.dst_addr();
    if usize::from(udp.len()) != ip.payload().len()
        || udp.src_port() == 0
        || udp.dst_port() == 0
        || (udp.checksum() != 0 && !udp.verify_checksum(&src.into(), &dst.into()))
    {
        return None;
    }
    Some((
        Flow {
            source: SocketAddrV4::new(src, udp.src_port()),
            destination: SocketAddrV4::new(dst, udp.dst_port()),
        },
        bytes.slice(usize::from(ip.header_len()) + 8..),
    ))
}
pub fn udp_frame(flow: Flow, body: &[u8]) -> Bytes {
    let len = 28 + body.len();
    let mut bytes = vec![0; len];
    let mut ip = Ipv4Packet::new_unchecked(&mut bytes[..]);
    ip.set_version(4);
    ip.set_header_len(20);
    ip.set_total_len(len as u16);
    ip.set_hop_limit(64);
    ip.set_next_header(IpProtocol::Udp);
    let src = *flow.source.ip();
    let dst = *flow.destination.ip();
    ip.set_src_addr(src);
    ip.set_dst_addr(dst);
    ip.fill_checksum();
    let mut udp = UdpPacket::new_unchecked(ip.payload_mut());
    udp.set_len((8 + body.len()) as u16);
    udp.set_src_port(flow.source.port());
    udp.set_dst_port(flow.destination.port());
    udp.payload_mut().copy_from_slice(body);
    udp.fill_checksum(&src.into(), &dst.into());
    bytes.into()
}
