//! The drone node: accepts pinned pilot connections, enforces a single
//! control lock, feeds stick input into the flight controller (simulator),
//! streams telemetry and registers with a rendezvous server for NAT traversal.

use crate::identity::{Fingerprint, Identity};
use crate::net;
use crate::pinning::PinSet;
use crate::proto::{
    self, Command, CommandReply, Downlink, FlightMode, PunchRequest, RvReply, RvRequest, Sticks,
    Telemetry, Uplink,
};
use crate::rendezvous::RendezvousTarget;
use crate::sim::{SimConfig, SimDrone};
use crate::transport::{self, peer_fingerprint, Profile, ALPN_LINK, ALPN_RENDEZVOUS, SNI};
use anyhow::{bail, Context, Result};
use quinn::{Connection, Endpoint, VarInt};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::time::{interval, sleep, timeout, MissedTickBehavior};
use tracing::{info, warn};

#[derive(Debug, Clone)]
pub struct DroneConfig {
    pub bind: SocketAddr,
    /// Pilots allowed to connect (pinned fingerprints).
    pub allowed_pilots: Vec<Fingerprint>,
    pub rendezvous: Option<RendezvousTarget>,
    pub sim: SimConfig,
    pub loop_hz: u32,
    pub telemetry_hz: u32,
}

impl DroneConfig {
    pub fn new(bind: SocketAddr, allowed_pilots: Vec<Fingerprint>) -> Self {
        Self {
            bind,
            allowed_pilots,
            rendezvous: None,
            sim: SimConfig::default(),
            loop_hz: 50,
            telemetry_hz: 20,
        }
    }
}

struct Shared {
    sim: SimDrone,
    sticks: Sticks,
    last_ctrl: Option<Instant>,
    last_seq: Option<u32>,
    lost: u32,
    controller: Option<(Connection, Fingerprint)>,
    started: Instant,
    tel_seq: u32,
}

pub struct DroneNode {
    pub endpoint: Endpoint,
    pub fingerprint: Fingerprint,
    shared: Arc<Mutex<Shared>>,
}

impl DroneNode {
    pub async fn start(identity: &Identity, cfg: DroneConfig) -> Result<DroneNode> {
        if cfg.allowed_pilots.is_empty() {
            bail!("refusing to start: no pilot fingerprints are allowed");
        }
        let pins = PinSet::Only(cfg.allowed_pilots.clone());
        let server_cfg =
            transport::server_config(identity, pins.clone(), ALPN_LINK, Profile::Link)?;
        let endpoint = Endpoint::server(server_cfg, cfg.bind)
            .with_context(|| format!("binding UDP {}", cfg.bind))?;

        let shared = Arc::new(Mutex::new(Shared {
            sim: SimDrone::new(cfg.sim.clone()),
            sticks: Sticks::default(),
            last_ctrl: None,
            last_seq: None,
            lost: 0,
            controller: None,
            started: Instant::now(),
            tel_seq: 0,
        }));

        tokio::spawn(accept_loop(endpoint.clone(), shared.clone(), pins.clone()));
        tokio::spawn(flight_loop(shared.clone(), cfg.loop_hz, cfg.telemetry_hz));

        if let Some(rv) = cfg.rendezvous {
            let rv_cfg = transport::client_config(
                identity,
                PinSet::Only(vec![rv.fingerprint]),
                ALPN_RENDEZVOUS,
                Profile::Signaling,
            )?;
            // Used only to send hole-punching packets toward the pilot.
            let punch_cfg =
                transport::client_config(identity, pins.clone(), ALPN_LINK, Profile::Link)?;
            tokio::spawn(rendezvous_loop(
                endpoint.clone(),
                rv,
                rv_cfg,
                punch_cfg,
                pins,
            ));
        }

        Ok(DroneNode {
            endpoint,
            fingerprint: identity.fingerprint,
            shared,
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.endpoint.local_addr()?)
    }

    pub fn mode(&self) -> FlightMode {
        self.shared.lock().unwrap().sim.mode
    }

    /// Fingerprint of the pilot currently holding the control lock.
    pub fn controller(&self) -> Option<Fingerprint> {
        self.shared
            .lock()
            .unwrap()
            .controller
            .as_ref()
            .map(|(_, fp)| *fp)
    }
}

async fn accept_loop(ep: Endpoint, shared: Arc<Mutex<Shared>>, pins: PinSet) {
    while let Some(incoming) = ep.accept().await {
        let shared = shared.clone();
        let pins = pins.clone();
        tokio::spawn(async move {
            let remote = incoming.remote_address();
            let conn = match incoming.await {
                Ok(c) => c,
                Err(e) => {
                    warn!(%remote, "handshake rejected: {e}");
                    return;
                }
            };
            // TLS already enforced the pin; check again so a config mistake
            // can never silently open the drone up.
            match peer_fingerprint(&conn) {
                Some(fp) if pins.allows(&fp) => handle_pilot(conn, fp, shared).await,
                _ => conn.close(VarInt::from_u32(1), b"not authorised"),
            }
        });
    }
}

/// Grant (or confirm) the control lock for `conn`.
///
/// The lock goes to the connection a pilot actually *uses* (first control
/// packet or command), not to every completed handshake: the pilot races
/// several candidate paths and may finish more than one handshake.
///
/// Rules: the holder keeps it; the same pilot may move it to a new
/// connection (IP change, app restart); a different pilot may only take it
/// once the holder's control stream has gone stale.
fn claim(s: &mut Shared, conn: &Connection, fp: Fingerprint) -> bool {
    if let Some((cur, _)) = &s.controller {
        if cur.stable_id() == conn.stable_id() {
            return true;
        }
    }
    let fresh = s
        .last_ctrl
        .is_some_and(|t| t.elapsed() < s.sim.cfg.hold_after);
    let locked_by_other = matches!(&s.controller, Some((_, cur_fp)) if *cur_fp != fp && fresh);
    if locked_by_other {
        warn!(pilot = %fp.short(), "refused: drone is locked to another pilot");
        conn.close(VarInt::from_u32(3), b"drone locked to another pilot");
        return false;
    }
    if let Some((old, _)) = s.controller.take() {
        old.close(
            VarInt::from_u32(2),
            b"control taken over by a newer session",
        );
    }
    s.controller = Some((conn.clone(), fp));
    s.last_seq = None;
    s.lost = 0;
    info!(pilot = %fp.short(), remote = %conn.remote_address(), "control lock granted");
    true
}

async fn handle_pilot(conn: Connection, fp: Fingerprint, shared: Arc<Mutex<Shared>>) {
    info!(pilot = %fp.short(), remote = %conn.remote_address(), "pilot authenticated");
    let dg = tokio::spawn(datagram_loop(conn.clone(), shared.clone(), fp));
    let cmd = tokio::spawn(command_loop(conn.clone(), shared.clone(), fp));
    let reason = conn.closed().await;
    dg.abort();
    cmd.abort();
    let was_controller = {
        let mut s = shared.lock().unwrap();
        let mine = s
            .controller
            .as_ref()
            .is_some_and(|(c, _)| c.stable_id() == conn.stable_id());
        if mine {
            s.controller = None;
        }
        mine
    };
    if was_controller {
        warn!(pilot = %fp.short(), "controlling pilot link closed: {reason}");
    }
}

async fn datagram_loop(conn: Connection, shared: Arc<Mutex<Shared>>, fp: Fingerprint) {
    while let Ok(data) = conn.read_datagram().await {
        let Ok(msg) = proto::decode::<Uplink>(&data) else {
            continue;
        };
        match msg {
            Uplink::Control { seq, sticks } => {
                let mut s = shared.lock().unwrap();
                if !claim(&mut s, &conn, fp) {
                    return;
                }
                if let Some(last) = s.last_seq {
                    if seq <= last {
                        continue; // reordered / duplicate: older than what we have
                    }
                    s.lost = s.lost.saturating_add(seq - last - 1);
                }
                s.last_seq = Some(seq);
                s.sticks = sticks.sanitized();
                s.last_ctrl = Some(Instant::now());
            }
            Uplink::Ping { nonce, sent_us } => {
                let pong = proto::encode(&Downlink::Pong { nonce, sent_us });
                let _ = conn.send_datagram(pong.into());
            }
        }
    }
}

async fn command_loop(conn: Connection, shared: Arc<Mutex<Shared>>, fp: Fingerprint) {
    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
        let shared = shared.clone();
        let conn = conn.clone();
        tokio::spawn(async move {
            let reply = match proto::recv_msg::<Command>(&mut recv).await {
                Ok(cmd) => {
                    let mut s = shared.lock().unwrap();
                    if !claim(&mut s, &conn, fp) {
                        CommandReply::Rejected("drone locked to another pilot".into())
                    } else {
                        let r = s.sim.command(&cmd);
                        info!(?cmd, result = ?r, "command");
                        match r {
                            Ok(mode) => CommandReply::Ok { mode },
                            Err(e) => CommandReply::Rejected(e),
                        }
                    }
                }
                Err(e) => CommandReply::Rejected(format!("bad command: {e}")),
            };
            let _ = proto::send_msg(&mut send, &reply).await;
        });
    }
}

async fn flight_loop(shared: Arc<Mutex<Shared>>, loop_hz: u32, telemetry_hz: u32) {
    let mut tick = interval(Duration::from_secs_f64(1.0 / loop_hz.max(1) as f64));
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let tel_every = (loop_hz / telemetry_hz.max(1)).max(1) as u64;
    let mut last = Instant::now();
    let mut n: u64 = 0;
    loop {
        tick.tick().await;
        let now = Instant::now();
        let dt = (now - last).as_secs_f64().min(0.1);
        last = now;
        n += 1;

        let (events, out) = {
            let mut s = shared.lock().unwrap();
            let age = s.last_ctrl.map_or(Duration::MAX, |t| now - t);
            let sticks = s.sticks;
            s.sim.step(dt, sticks, age);
            let events = std::mem::take(&mut s.sim.events);
            let out = if n.is_multiple_of(tel_every) {
                s.controller.as_ref().map(|(c, _)| c.clone()).map(|conn| {
                    s.tel_seq = s.tel_seq.wrapping_add(1);
                    let t = telemetry(&s, age, conn.rtt());
                    (conn, t)
                })
            } else {
                None
            };
            (events, out)
        };

        for e in events {
            if e.contains("FAILSAFE") {
                warn!("flight mode {e}");
            } else {
                info!("flight mode {e}");
            }
        }
        if let Some((conn, t)) = out {
            let _ = conn.send_datagram(proto::encode(&Downlink::Telemetry(t)).into());
        }
    }
}

fn telemetry(s: &Shared, age: Duration, rtt: Duration) -> Telemetry {
    let (lat, lon) = s.sim.lat_lon();
    Telemetry {
        seq: s.tel_seq,
        uptime_ms: s.started.elapsed().as_millis() as u64,
        mode: s.sim.mode,
        lat,
        lon,
        alt_m: s.sim.pos[2] as f32,
        vel_enu: s.sim.vel.map(|v| v as f32),
        heading_deg: s.sim.heading_deg as f32,
        battery_pct: s.sim.battery_pct as f32,
        dist_home_m: s.sim.dist_home() as f32,
        ctrl_age_ms: age.as_millis().min(u32::MAX as u128) as u32,
        ctrl_lost: s.lost,
        link_rtt_ms: rtt.as_secs_f32() * 1000.0,
    }
}

// ------------------------------------------------------------- rendezvous

async fn rendezvous_loop(
    ep: Endpoint,
    rv: RendezvousTarget,
    rv_cfg: quinn::ClientConfig,
    punch_cfg: quinn::ClientConfig,
    pins: PinSet,
) {
    let mut backoff = Duration::from_secs(1);
    loop {
        match register_once(&ep, &rv, &rv_cfg, &punch_cfg, &pins, &mut backoff).await {
            Ok(()) => {}
            Err(e) => warn!("rendezvous: {e:#}; retrying in {backoff:?}"),
        }
        sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}

async fn register_once(
    ep: &Endpoint,
    rv: &RendezvousTarget,
    rv_cfg: &quinn::ClientConfig,
    punch_cfg: &quinn::ClientConfig,
    pins: &PinSet,
    backoff: &mut Duration,
) -> Result<()> {
    let conn = ep
        .connect_with(rv_cfg.clone(), rv.addr, SNI)?
        .await
        .context("connecting to rendezvous")?;
    let local_addrs = net::local_candidates(ep.local_addr()?);
    let (mut s, mut r) = conn.open_bi().await?;
    proto::send_msg(&mut s, &RvRequest::Register { local_addrs }).await?;
    match proto::recv_msg::<RvReply>(&mut r).await? {
        RvReply::Registered { observed } => {
            info!(%observed, rendezvous = %rv.addr, "registered with rendezvous; public address learned");
            *backoff = Duration::from_secs(1);
        }
        RvReply::Error(e) => bail!("registration refused: {e}"),
        other => bail!("unexpected reply {other:?}"),
    }

    loop {
        let mut uni = conn
            .accept_uni()
            .await
            .context("rendezvous connection lost")?;
        let req: PunchRequest = match proto::recv_msg(&mut uni).await {
            Ok(r) => r,
            Err(e) => {
                warn!("bad punch request: {e:#}");
                continue;
            }
        };
        if !pins.allows(&req.from) {
            warn!(from = %req.from.short(), "ignoring punch request from unauthorised peer");
            continue;
        }
        info!(pilot = %req.from.short(), candidates = ?req.candidates, "hole punching toward pilot");
        for addr in req.candidates {
            // Outbound QUIC Initial packets open our NAT mapping / firewall
            // pinhole for the pilot's address. The attempt itself is expected
            // to fail (the pilot is not a QUIC server) and is dropped.
            if let Ok(connecting) = ep.connect_with(punch_cfg.clone(), addr, SNI) {
                tokio::spawn(async move {
                    let _ = timeout(Duration::from_millis(1500), connecting).await;
                });
            }
        }
    }
}
