//! Rendezvous server: run it on any machine with a public IP (a $5 VPS).
//!
//! It never sees flight traffic. It only
//! 1. lets drones register (keyed by their *proven* certificate fingerprint),
//! 2. tells a pilot the drone's public + LAN addresses,
//! 3. tells the drone to punch a hole toward the pilot.
//!
//! Because pilot and drone pin each other's keys end to end, a compromised
//! rendezvous server can deny service but cannot impersonate either side.

use crate::identity::{Fingerprint, Identity};
use crate::net::dedup;
use crate::pinning::PinSet;
use crate::proto::{self, PunchRequest, RvReply, RvRequest};
use crate::transport::{self, peer_fingerprint, Profile, ALPN_RENDEZVOUS};
use anyhow::{Context, Result};
use quinn::{Connection, Endpoint};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tracing::{info, warn};

/// Where to find a rendezvous server and which key it must present.
#[derive(Debug, Clone, Copy)]
pub struct RendezvousTarget {
    pub addr: SocketAddr,
    pub fingerprint: Fingerprint,
}

struct Registration {
    conn: Connection,
    candidates: Vec<SocketAddr>,
}

type Registry = Arc<Mutex<HashMap<Fingerprint, Registration>>>;

pub struct RendezvousServer {
    pub endpoint: Endpoint,
    registry: Registry,
}

impl RendezvousServer {
    pub fn bind(identity: &Identity, addr: SocketAddr) -> Result<Self> {
        let cfg =
            transport::server_config(identity, PinSet::Any, ALPN_RENDEZVOUS, Profile::Signaling)?;
        let endpoint =
            Endpoint::server(cfg, addr).with_context(|| format!("binding UDP {addr}"))?;
        Ok(Self {
            endpoint,
            registry: Arc::default(),
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.endpoint.local_addr()?)
    }

    pub async fn serve(self) -> Result<()> {
        while let Some(incoming) = self.endpoint.accept().await {
            let registry = self.registry.clone();
            tokio::spawn(async move {
                let conn = match incoming.await {
                    Ok(c) => c,
                    Err(e) => {
                        warn!("handshake failed: {e}");
                        return;
                    }
                };
                let Some(fp) = peer_fingerprint(&conn) else {
                    return;
                };
                let observed = conn.remote_address();
                info!(peer = %fp.short(), %observed, "peer connected");
                if let Err(e) = serve_peer(&conn, fp, observed, &registry).await {
                    info!(peer = %fp.short(), "peer gone: {e:#}");
                }
                let mut reg = registry.lock().unwrap();
                if reg
                    .get(&fp)
                    .is_some_and(|r| r.conn.stable_id() == conn.stable_id())
                {
                    reg.remove(&fp);
                    info!(peer = %fp.short(), "drone unregistered");
                }
            });
        }
        Ok(())
    }
}

async fn serve_peer(
    conn: &Connection,
    fp: Fingerprint,
    observed: SocketAddr,
    registry: &Registry,
) -> Result<()> {
    loop {
        let (mut send, mut recv) = conn.accept_bi().await?;
        let req: RvRequest = proto::recv_msg(&mut recv).await?;
        let reply = match req {
            RvRequest::Register { local_addrs } => {
                let candidates = dedup(std::iter::once(observed).chain(local_addrs));
                info!(drone = %fp.short(), ?candidates, "drone registered");
                registry.lock().unwrap().insert(
                    fp,
                    Registration {
                        conn: conn.clone(),
                        candidates,
                    },
                );
                RvReply::Registered { observed }
            }
            RvRequest::Connect {
                target,
                local_addrs,
            } => {
                let found = registry
                    .lock()
                    .unwrap()
                    .get(&target)
                    .map(|r| (r.conn.clone(), r.candidates.clone()));
                match found {
                    None => RvReply::Error("drone is not online".into()),
                    Some((drone_conn, drone_candidates)) => {
                        let pilot_candidates = dedup(std::iter::once(observed).chain(local_addrs));
                        let punch = PunchRequest {
                            from: fp,
                            candidates: pilot_candidates,
                        };
                        match notify(&drone_conn, &punch).await {
                            Ok(()) => {
                                info!(pilot = %fp.short(), drone = %target.short(), "introduced peers");
                                RvReply::Peer {
                                    candidates: drone_candidates,
                                    observed,
                                }
                            }
                            Err(e) => RvReply::Error(format!("could not reach drone: {e}")),
                        }
                    }
                }
            }
        };
        proto::send_msg(&mut send, &reply).await?;
    }
}

async fn notify(drone: &Connection, msg: &PunchRequest) -> Result<()> {
    let mut uni = drone.open_uni().await?;
    proto::send_msg(&mut uni, msg).await
}
