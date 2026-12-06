//! Pilot / ground-station side of the link.
//!
//! [`Link`] keeps a connection to one pinned drone alive (reconnecting and
//! re-punching through NATs when the path breaks), streams stick input at a
//! fixed rate, measures end-to-end latency and exposes the latest telemetry.

use crate::identity::{Fingerprint, Identity};
use crate::net;
use crate::pinning::PinSet;
use crate::proto::{
    self, Command, CommandReply, Downlink, RvReply, RvRequest, Sticks, Telemetry, Uplink,
};
use crate::rendezvous::RendezvousTarget;
use crate::transport::{self, peer_fingerprint, Profile, ALPN_LINK, ALPN_RENDEZVOUS, SNI};
use anyhow::{anyhow, bail, Context, Result};
use quinn::{Connection, Endpoint, VarInt};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::{interval, sleep, timeout, MissedTickBehavior};
use tracing::{info, warn};

const RTT_WINDOW: usize = 600;

/// How to reach the drone.
#[derive(Debug, Clone)]
pub enum Route {
    /// Known address (same LAN, public IP, VPN …).
    Direct(SocketAddr),
    /// Look the drone up on a rendezvous server and hole-punch.
    Rendezvous(RendezvousTarget),
}

#[derive(Debug, Clone)]
pub struct PilotConfig {
    pub bind: SocketAddr,
    pub drone: Fingerprint,
    pub route: Route,
    pub control_hz: u32,
}

#[derive(Default)]
struct PilotState {
    sticks: Sticks,
    uplink_paused: bool,
    telemetry: Option<Telemetry>,
    rtt_ms: VecDeque<f64>,
}

struct Inner {
    state: Mutex<PilotState>,
    conn: watch::Receiver<Option<Connection>>,
    endpoint: Endpoint,
    epoch: Instant,
    shutting_down: AtomicBool,
}

#[derive(Debug, Clone, Copy)]
pub struct RttStats {
    pub samples: usize,
    pub min: f64,
    pub p50: f64,
    pub p95: f64,
    pub max: f64,
}

#[derive(Clone)]
pub struct Link {
    inner: Arc<Inner>,
}

impl Link {
    pub async fn start(identity: &Identity, cfg: PilotConfig) -> Result<Link> {
        let endpoint =
            Endpoint::client(cfg.bind).with_context(|| format!("binding UDP {}", cfg.bind))?;
        let link_cfg = transport::client_config(
            identity,
            PinSet::Only(vec![cfg.drone]),
            ALPN_LINK,
            Profile::Link,
        )?;
        let rv_cfg = match &cfg.route {
            Route::Rendezvous(rv) => Some(transport::client_config(
                identity,
                PinSet::Only(vec![rv.fingerprint]),
                ALPN_RENDEZVOUS,
                Profile::Signaling,
            )?),
            Route::Direct(_) => None,
        };
        let (tx, rx) = watch::channel(None);
        let inner = Arc::new(Inner {
            state: Mutex::default(),
            conn: rx,
            endpoint,
            epoch: Instant::now(),
            shutting_down: AtomicBool::new(false),
        });
        tokio::spawn(supervisor(inner.clone(), tx, cfg.clone(), link_cfg, rv_cfg));
        tokio::spawn(control_loop(inner.clone(), cfg.control_hz));
        Ok(Link { inner })
    }

    pub fn connection(&self) -> Option<Connection> {
        self.inner.conn.borrow().clone()
    }

    pub async fn wait_connected(&self, within: Duration) -> Result<Connection> {
        let mut rx = self.inner.conn.clone();
        let conn = timeout(within, rx.wait_for(|c| c.is_some()))
            .await
            .map_err(|_| anyhow!("no link to drone within {within:?}"))??
            .clone();
        conn.ok_or_else(|| anyhow!("link dropped"))
    }

    pub fn set_sticks(&self, sticks: Sticks) {
        self.inner.state.lock().unwrap().sticks = sticks.sanitized();
    }

    pub fn sticks(&self) -> Sticks {
        self.inner.state.lock().unwrap().sticks
    }

    /// Stop sending control packets (to exercise the drone's failsafe).
    pub fn pause_uplink(&self, paused: bool) {
        self.inner.state.lock().unwrap().uplink_paused = paused;
    }

    pub fn telemetry(&self) -> Option<Telemetry> {
        self.inner.state.lock().unwrap().telemetry.clone()
    }

    /// End-to-end application RTT (pilot -> drone -> pilot), recent window.
    pub fn rtt_stats(&self) -> Option<RttStats> {
        let mut v: Vec<f64> = self
            .inner
            .state
            .lock()
            .unwrap()
            .rtt_ms
            .iter()
            .copied()
            .collect();
        if v.is_empty() {
            return None;
        }
        v.sort_by(|a, b| a.total_cmp(b));
        let pct = |p: f64| v[((v.len() - 1) as f64 * p).round() as usize];
        Some(RttStats {
            samples: v.len(),
            min: v[0],
            p50: pct(0.5),
            p95: pct(0.95),
            max: v[v.len() - 1],
        })
    }

    /// Send a command over a reliable stream and wait for the drone's reply.
    pub async fn command(&self, cmd: Command) -> Result<CommandReply> {
        let conn = self.wait_connected(Duration::from_secs(5)).await?;
        timeout(Duration::from_secs(3), async {
            let (mut s, mut r) = conn.open_bi().await?;
            proto::send_msg(&mut s, &cmd).await?;
            proto::recv_msg::<CommandReply>(&mut r).await
        })
        .await
        .context("command timed out")?
    }

    /// Wait until telemetry satisfies `pred`.
    pub async fn wait_for(
        &self,
        within: Duration,
        pred: impl Fn(&Telemetry) -> bool,
    ) -> Result<Telemetry> {
        let deadline = Instant::now() + within;
        loop {
            if let Some(t) = self.telemetry() {
                if pred(&t) {
                    return Ok(t);
                }
            }
            if Instant::now() >= deadline {
                bail!(
                    "condition not reached within {within:?} (last mode: {:?})",
                    self.telemetry().map(|t| t.mode)
                );
            }
            sleep(Duration::from_millis(20)).await;
        }
    }

    pub async fn shutdown(&self) {
        self.inner.shutting_down.store(true, Ordering::SeqCst);
        if let Some(c) = self.connection() {
            c.close(VarInt::from_u32(0), b"pilot exit");
        }
        let _ = timeout(Duration::from_secs(1), self.inner.endpoint.wait_idle()).await;
    }
}

async fn supervisor(
    inner: Arc<Inner>,
    tx: watch::Sender<Option<Connection>>,
    cfg: PilotConfig,
    link_cfg: quinn::ClientConfig,
    rv_cfg: Option<quinn::ClientConfig>,
) {
    let mut backoff = Duration::from_millis(250);
    loop {
        if inner.shutting_down.load(Ordering::SeqCst) {
            return;
        }
        match establish(&inner.endpoint, &cfg, &link_cfg, rv_cfg.as_ref()).await {
            Ok(conn) => {
                backoff = Duration::from_millis(250);
                info!(remote = %conn.remote_address(), handshake_rtt = ?conn.rtt(), "linked to drone");
                let _ = tx.send(Some(conn.clone()));
                let rx_task = tokio::spawn(downlink_loop(inner.clone(), conn.clone()));
                let reason = conn.closed().await;
                rx_task.abort();
                let _ = tx.send(None);
                if inner.shutting_down.load(Ordering::SeqCst) {
                    return;
                }
                warn!("link lost ({reason}); reconnecting");
            }
            Err(e) => warn!("connect failed: {e:#}; retrying in {backoff:?}"),
        }
        sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(5));
    }
}

async fn establish(
    ep: &Endpoint,
    cfg: &PilotConfig,
    link_cfg: &quinn::ClientConfig,
    rv_cfg: Option<&quinn::ClientConfig>,
) -> Result<Connection> {
    let candidates = match &cfg.route {
        Route::Direct(addr) => vec![*addr],
        Route::Rendezvous(rv) => {
            let rv_cfg = rv_cfg.context("missing rendezvous config")?;
            let rvc = ep
                .connect_with(rv_cfg.clone(), rv.addr, SNI)?
                .await
                .context("rendezvous unreachable")?;
            let (mut s, mut r) = rvc.open_bi().await?;
            let local_addrs = net::local_candidates(ep.local_addr()?);
            proto::send_msg(
                &mut s,
                &RvRequest::Connect {
                    target: cfg.drone,
                    local_addrs,
                },
            )
            .await?;
            let reply: RvReply = proto::recv_msg(&mut r).await?;
            rvc.close(VarInt::from_u32(0), b"done");
            match reply {
                RvReply::Peer {
                    candidates,
                    observed,
                } => {
                    info!(our_public_addr = %observed, drone_candidates = ?candidates, "rendezvous introduced us");
                    candidates
                }
                RvReply::Error(e) => bail!("rendezvous: {e}"),
                other => bail!("unexpected rendezvous reply {other:?}"),
            }
        }
    };

    // Race all candidate paths; the first completed handshake wins.
    let mut set = JoinSet::new();
    for addr in candidates {
        let ep = ep.clone();
        let c = link_cfg.clone();
        set.spawn(async move {
            let connecting = ep.connect_with(c, addr, SNI)?;
            let conn = timeout(Duration::from_secs(6), connecting)
                .await
                .map_err(|_| anyhow!("{addr}: handshake timed out"))??;
            Ok::<_, anyhow::Error>(conn)
        });
    }
    let mut last_err = anyhow!("no candidate addresses");
    while let Some(res) = set.join_next().await {
        match res {
            Ok(Ok(conn)) => {
                set.abort_all();
                if peer_fingerprint(&conn) != Some(cfg.drone) {
                    conn.close(VarInt::from_u32(1), b"wrong identity");
                    bail!("peer identity mismatch");
                }
                return Ok(conn);
            }
            Ok(Err(e)) => last_err = e,
            Err(e) => last_err = e.into(),
        }
    }
    Err(last_err)
}

async fn downlink_loop(inner: Arc<Inner>, conn: Connection) {
    while let Ok(data) = conn.read_datagram().await {
        match proto::decode::<Downlink>(&data) {
            Ok(Downlink::Telemetry(t)) => {
                let mut s = inner.state.lock().unwrap();
                let newer = s.telemetry.as_ref().is_none_or(|old| {
                    t.seq > old.seq || t.uptime_ms + 1000 < old.uptime_ms // drone rebooted
                });
                if newer {
                    s.telemetry = Some(t);
                }
            }
            Ok(Downlink::Pong { sent_us, .. }) => {
                let now_us = inner.epoch.elapsed().as_micros() as u64;
                let rtt = now_us.saturating_sub(sent_us) as f64 / 1000.0;
                let mut s = inner.state.lock().unwrap();
                if s.rtt_ms.len() >= RTT_WINDOW {
                    s.rtt_ms.pop_front();
                }
                s.rtt_ms.push_back(rtt);
            }
            Err(_) => {}
        }
    }
}

async fn control_loop(inner: Arc<Inner>, control_hz: u32) {
    let hz = control_hz.max(1);
    let mut tick = interval(Duration::from_secs_f64(1.0 / hz as f64));
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let ping_every = (hz / 5).max(1) as u64; // 5 latency probes per second
    let mut seq: u32 = 0;
    let mut nonce: u32 = 0;
    let mut n: u64 = 0;
    loop {
        tick.tick().await;
        if inner.shutting_down.load(Ordering::SeqCst) {
            return;
        }
        let conn = inner.conn.borrow().clone();
        let Some(conn) = conn else { continue };
        let (sticks, paused) = {
            let s = inner.state.lock().unwrap();
            (s.sticks, s.uplink_paused)
        };
        if paused {
            continue;
        }
        seq = seq.wrapping_add(1);
        let _ = conn.send_datagram(proto::encode(&Uplink::Control { seq, sticks }).into());
        n += 1;
        if n.is_multiple_of(ping_every) {
            nonce = nonce.wrapping_add(1);
            let sent_us = inner.epoch.elapsed().as_micros() as u64;
            let _ = conn.send_datagram(proto::encode(&Uplink::Ping { nonce, sent_us }).into());
        }
    }
}

/// One-line human-readable status.
pub fn status_line(t: &Telemetry, rtt: Option<RttStats>) -> String {
    let rtt = rtt
        .map(|r| format!("rtt p50 {:.1}ms p95 {:.1}ms", r.p50, r.p95))
        .unwrap_or_else(|| "rtt n/a".into());
    format!(
        "[{:<10}] alt {:6.1}m  {:.6},{:.6}  gs {:5.1}m/s  hdg {:03.0}°  home {:6.1}m  batt {:4.1}%  {}  ctrl-age {:3}ms lost {}",
        format!("{:?}", t.mode),
        t.alt_m,
        t.lat,
        t.lon,
        t.ground_speed(),
        t.heading_deg,
        t.dist_home_m,
        t.battery_pct,
        rtt,
        t.ctrl_age_ms,
        t.ctrl_lost,
    )
}
