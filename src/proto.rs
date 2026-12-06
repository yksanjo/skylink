//! Wire protocol. Everything is encoded with `postcard` (compact, no-std
//! friendly, so the same types can later run on a microcontroller).
//!
//! * Unreliable QUIC datagrams: [`Uplink`] (pilot -> drone, 50 Hz stick input
//!   and pings) and [`Downlink`] (drone -> pilot, 20 Hz telemetry and
//!   pongs). Latest-wins semantics; sequence numbers discard reordered packets.
//! * Reliable bidirectional streams: one [`Command`] -> one [`CommandReply`].

use crate::identity::Fingerprint;
use anyhow::{Context, Result};
use quinn::{RecvStream, SendStream};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::net::SocketAddr;

/// Max size of a reliable message (commands, signalling).
const MAX_MSG: usize = 16 * 1024;

/// Stick positions, each in -1.0..=1.0. Mode-2 layout:
/// roll/pitch on the right stick, throttle (climb rate)/yaw on the left.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, Default, PartialEq)]
pub struct Sticks {
    pub roll: f32,
    pub pitch: f32,
    pub throttle: f32,
    pub yaw: f32,
}

impl Sticks {
    /// Clamp to range and replace NaN/inf with 0 – never trust the wire.
    pub fn sanitized(self) -> Self {
        fn c(v: f32) -> f32 {
            if v.is_finite() {
                v.clamp(-1.0, 1.0)
            } else {
                0.0
            }
        }
        Self {
            roll: c(self.roll),
            pitch: c(self.pitch),
            throttle: c(self.throttle),
            yaw: c(self.yaw),
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum Uplink {
    Control { seq: u32, sticks: Sticks },
    Ping { nonce: u32, sent_us: u64 },
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum Downlink {
    Telemetry(Telemetry),
    Pong { nonce: u32, sent_us: u64 },
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlightMode {
    /// Motors off.
    Disarmed,
    /// Armed, on the ground, waiting for takeoff.
    Idle,
    TakingOff,
    /// Pilot stick control (velocity / position-assist style).
    Manual,
    /// Hover in place (link failsafe or explicit).
    Hold,
    ReturnHome,
    Landing,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Telemetry {
    pub seq: u32,
    pub uptime_ms: u64,
    pub mode: FlightMode,
    pub lat: f64,
    pub lon: f64,
    pub alt_m: f32,
    /// Velocity east / north / up in m/s.
    pub vel_enu: [f32; 3],
    pub heading_deg: f32,
    pub battery_pct: f32,
    pub dist_home_m: f32,
    /// How old the newest pilot control packet is, as seen by the drone.
    pub ctrl_age_ms: u32,
    /// Control packets the drone detected as lost this session.
    pub ctrl_lost: u32,
    /// QUIC smoothed RTT measured by the drone.
    pub link_rtt_ms: f32,
}

impl Telemetry {
    pub fn ground_speed(&self) -> f32 {
        self.vel_enu[0].hypot(self.vel_enu[1])
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub enum Command {
    Arm,
    Disarm,
    Takeoff {
        alt_m: f32,
    },
    Land,
    ReturnHome,
    /// Hover in place.
    Hold,
    /// Pilot takes stick control back (after Hold / RTH / Landing).
    Resume,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub enum CommandReply {
    Ok { mode: FlightMode },
    Rejected(String),
}

// ---------------------------------------------------------------- rendezvous

#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum RvRequest {
    /// Drone: "I am online, here are my local addresses."
    Register { local_addrs: Vec<SocketAddr> },
    /// Pilot: "Put me in touch with this drone."
    Connect {
        target: Fingerprint,
        local_addrs: Vec<SocketAddr>,
    },
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum RvReply {
    Registered {
        observed: SocketAddr,
    },
    Peer {
        candidates: Vec<SocketAddr>,
        observed: SocketAddr,
    },
    Error(String),
}

/// Rendezvous -> drone: a pilot wants to connect, punch a hole toward it.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct PunchRequest {
    pub from: Fingerprint,
    pub candidates: Vec<SocketAddr>,
}

// ------------------------------------------------------------------ helpers

pub fn encode<T: Serialize>(v: &T) -> Vec<u8> {
    postcard::to_stdvec(v).expect("postcard encoding of in-memory value cannot fail")
}

pub fn decode<T: DeserializeOwned>(b: &[u8]) -> Result<T> {
    postcard::from_bytes(b).context("malformed message")
}

/// Write one message and close the sending side of the stream.
pub async fn send_msg<T: Serialize>(send: &mut SendStream, v: &T) -> Result<()> {
    send.write_all(&encode(v)).await?;
    send.finish()?;
    Ok(())
}

/// Read one message (until the peer finishes the stream).
pub async fn recv_msg<T: DeserializeOwned>(recv: &mut RecvStream) -> Result<T> {
    let buf = recv.read_to_end(MAX_MSG).await?;
    decode(&buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_datagram_is_tiny() {
        let msg = Uplink::Control {
            seq: 123_456,
            sticks: Sticks {
                roll: 0.1,
                pitch: -0.5,
                throttle: 0.0,
                yaw: 1.0,
            },
        };
        let bytes = encode(&msg);
        assert!(bytes.len() < 24, "control packet is {} bytes", bytes.len());
        match decode::<Uplink>(&bytes).unwrap() {
            Uplink::Control { seq, sticks } => {
                assert_eq!(seq, 123_456);
                assert_eq!(sticks.yaw, 1.0);
            }
            _ => panic!(),
        }
    }

    #[test]
    fn sanitize_rejects_garbage() {
        let s = Sticks {
            roll: f32::NAN,
            pitch: 9.0,
            throttle: -9.0,
            yaw: f32::INFINITY,
        }
        .sanitized();
        assert_eq!(
            s,
            Sticks {
                roll: 0.0,
                pitch: 1.0,
                throttle: -1.0,
                yaw: 0.0
            }
        );
    }

    #[test]
    fn garbage_bytes_do_not_decode() {
        assert!(decode::<Command>(&[0xff, 0xff, 0xff]).is_err());
    }
}
