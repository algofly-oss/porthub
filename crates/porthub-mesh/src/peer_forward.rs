//! Control messages for an enrolled-machine TCP forward. Data uses a bounded
//! multiplexed byte stream; the endpoint is fixed before that stream starts.
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

pub const HEADER: &str = "x-porthub-forward-dial";
pub const CAPABLE: &str = "x-porthub-forward-capable";
pub const PATH: &str = "/api/machines/client/forwards";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub peer: String,
    pub listen_on_peer: bool,
    pub address: SocketAddr,
    /// Connector port on the requesting machine for a reverse forward.
    pub local_port: u16,
}
impl Request {
    pub fn valid(&self) -> bool {
        !self.peer.is_empty()
            && self.peer.len() <= 253
            && self
                .peer
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
            && self.address.port() != 0
            && self.local_port != 0
            && (self.listen_on_peer || !self.address.ip().is_unspecified())
            && !self.address.ip().is_multicast()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Assignment {
    pub listen: bool,
    pub address: SocketAddr,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Ready {
    #[serde(default)]
    pub ready: bool,
    pub error: Option<String>,
}
