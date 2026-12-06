//! Small networking helpers: address resolution and local candidates.

use anyhow::{anyhow, Context, Result};
use std::net::{IpAddr, SocketAddr, UdpSocket};

/// Resolve `host:port` or `ip:port`, preferring IPv4.
pub async fn resolve(s: &str) -> Result<SocketAddr> {
    if let Ok(a) = s.parse() {
        return Ok(a);
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host(s)
        .await
        .with_context(|| format!("resolving {s}"))?
        .collect();
    addrs
        .iter()
        .find(|a| a.is_ipv4())
        .or_else(|| addrs.first())
        .copied()
        .ok_or_else(|| anyhow!("{s} did not resolve to any address"))
}

/// Addresses on which this endpoint might be reachable from the same LAN.
/// (The public, NAT-mapped address is learned from the rendezvous server.)
pub fn local_candidates(bound: SocketAddr) -> Vec<SocketAddr> {
    if !bound.ip().is_unspecified() {
        return vec![bound];
    }
    primary_lan_ip()
        .map(|ip| vec![SocketAddr::new(ip, bound.port())])
        .unwrap_or_default()
}

/// The IP of the interface holding the default route. `connect` on a UDP
/// socket sends nothing; it only makes the kernel pick a source address.
fn primary_lan_ip() -> Option<IpAddr> {
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("8.8.8.8:80").ok()?;
    let ip = s.local_addr().ok()?.ip();
    (!ip.is_unspecified()).then_some(ip)
}

pub fn dedup(addrs: impl IntoIterator<Item = SocketAddr>) -> Vec<SocketAddr> {
    let mut out: Vec<SocketAddr> = Vec::new();
    for a in addrs {
        if !out.contains(&a) {
            out.push(a);
        }
    }
    out
}
