//! # skylink
//!
//! A secure, low-latency, peer-to-peer link between a pilot (ground station)
//! and a drone, designed to work across the public internet from anywhere.
//!
//! * **Transport** – QUIC (via `quinn`): 0-RTT-free TLS 1.3, connection
//!   migration when the drone's IP changes (LTE handover), unreliable
//!   datagrams for stick input / telemetry (no head-of-line blocking) and
//!   reliable streams for discrete commands (arm, takeoff, land …).
//! * **Locking** – every node has a self-generated key pair. Pilot and drone
//!   pin each other's certificate fingerprint (mutual TLS); nobody else can
//!   complete the handshake. On top of that the drone grants a single
//!   *control lock* to one pilot session at a time.
//! * **Global reach** – a tiny rendezvous server (any cheap VPS) tells the two
//!   peers each other's public address and coordinates UDP hole punching so
//!   that traffic then flows directly peer-to-peer, never through the server.
//! * **Safety** – the drone side runs a link-loss failsafe: hover after
//!   500 ms without fresh control input, return-to-home after 5 s.

pub mod drone;
pub mod identity;
pub mod net;
pub mod pilot;
pub mod pinning;
pub mod proto;
pub mod rendezvous;
pub mod sim;
pub mod transport;

pub use drone::{DroneConfig, DroneNode};
pub use identity::{Fingerprint, Identity};
pub use pilot::{Link, PilotConfig, Route};
pub use proto::{Command, CommandReply, FlightMode, Sticks, Telemetry};
pub use rendezvous::{RendezvousServer, RendezvousTarget};
pub use sim::SimConfig;
