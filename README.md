# skylink

A secure, low-latency **peer-to-peer link between a pilot and a drone**, written in
Rust. Pilot and drone can each be anywhere on the internet — behind home routers,
office firewalls or on a 4G/5G modem — and flight traffic flows **directly between
them**, never through a server.

```
            ┌──────────────────────┐
            │  rendezvous (VPS)    │  only introduces peers;
            │  public IP, UDP 4433 │  never sees flight traffic
            └─────▲──────────▲─────┘
       register   │          │  "connect me to drone <fp>"
                  │          │
┌─────────────────┴──┐    ┌──┴─────────────────┐
│ DRONE (LTE / Wi-Fi)│◄══►│ PILOT (laptop/GCS) │
│ companion computer │QUIC│ sticks 50 Hz  ───► │
│ failsafe + FC sim  │P2P │ ◄─── telemetry 20 Hz│
└────────────────────┘    └────────────────────┘
      mutual TLS 1.3, both sides pin each other's key
```

## What "locking" means here

1. **Key pinning (who may talk at all).** Every node generates its own key pair.
   Drone and pilot are paired by exchanging SHA-256 fingerprints. The QUIC/TLS 1.3
   handshake is *mutual* and both sides reject any key that is not pinned — an
   intruder cannot even finish a handshake, and the pilot will refuse an impostor
   drone. No certificate authority is involved.
2. **Control lock (who may fly right now).** Several pilots can be authorised
   (e.g. main + backup GCS), but only **one** holds control. The lock goes to the
   first connection that actually sends control input. Another pilot can only take
   over once the holder's control stream has gone stale (>500 ms). The same pilot
   reconnecting from a new IP takes its lock back immediately.

## Why it is low-latency

| Choice | Effect |
|---|---|
| Direct P2P path via UDP hole punching | No relay hop; latency ≈ the physical internet path |
| Stick input & telemetry as **unreliable QUIC datagrams** | No retransmit / head-of-line blocking; a lost packet is simply superseded 20 ms later |
| Sequence numbers, latest-wins | Reordered (older) packets are discarded, never applied |
| Tiny datagram send buffer (2 KiB) | Under congestion old commands are dropped instead of queued |
| Reliable streams only for discrete commands | Arm / takeoff / land / RTH are guaranteed and acknowledged |
| BBR congestion control | Tolerates random radio/LTE loss without collapsing throughput |
| QUIC connection migration | Survives the drone's IP changing (cell handover) without a new handshake |
| ~14-byte control packets (postcard encoding) | Minimal airtime |

Measured here (pilot → drone → pilot application round trip):

| Network | p50 | p95 | Spurious failsafes |
|---|---|---|---|
| localhost | 0.21 ms | 0.32 ms | 0 |
| emulated 45 ms ±10 ms each way, 3 % loss (`examples/netem.rs`) | 92.7 ms | 106.9 ms | 0 (49 packets lost, absorbed) |

Physics still applies: on a real network the round trip is roughly the
light-in-fibre path between pilot and drone (e.g. roughly 70–100 ms between US
and Europe). skylink adds well under a millisecond on top.

## Safety: link-loss failsafe (on the drone)

| Condition | Action |
|---|---|
| No fresh control packet for **500 ms** | Hover in place (`Hold`) |
| Control resumes | Back to `Manual` automatically |
| No control for **5 s** | Return to home at 20 m, then land and disarm |
| Link lost while armed on the ground | Disarm |
| Battery < 20 % / < 5 % | Return home / land immediately |
| Disarm requested in the air | Refused (use land) |

## Quick start (everything on one machine)

```bash
cargo test                 # unit + end-to-end tests over real QUIC sockets
./scripts/demo-local.sh    # rendezvous + drone + pilot, scripted flight
```

The demo arms, takes off, flies forward, banks, simulates a 1.5 s uplink dropout
(drone hovers, then recovers), returns home and lands.

## Deploying across the world

**1. Rendezvous server** — any VPS with a public IP, UDP port 4433 open:

```bash
skylink keygen --out ./rv-id            # prints RV_FP
skylink rendezvous --id ./rv-id --bind 0.0.0.0:4433
```

**2. Pairing** — on each device, create an identity and note its fingerprint:

```bash
skylink keygen --out ./drone-id         # on the drone  -> DRONE_FP
skylink keygen --out ./pilot-id         # on the laptop -> PILOT_FP
```

**3. Drone** (companion computer such as a Raspberry Pi or Jetson, on LTE or Wi-Fi):

```bash
skylink drone --id ./drone-id --allow-pilot $PILOT_FP \
  --rendezvous rv.example.com:4433 --rendezvous-fp $RV_FP \
  --home 47.3977,8.5456
```

**4. Pilot**, from anywhere:

```bash
skylink pilot --id ./pilot-id --drone-fp $DRONE_FP \
  --rendezvous rv.example.com:4433 --rendezvous-fp $RV_FP
```

Interactive console commands: `arm`, `takeoff 20`, `sticks <roll> <pitch> <throttle> <yaw>`,
`center`, `hold`, `resume`, `rth`, `land`, `disarm`, `drop <ms>` (failsafe test), `status`, `quit`.
Use `--script demo` for the scripted flight. On a LAN or VPN you can skip the
rendezvous with `--drone-addr host:5000`.

**Test under bad networks** without root:

```bash
cargo run --release --example netem -- 127.0.0.1:6000 127.0.0.1:5000 45 10 3
skylink pilot ... --drone-addr 127.0.0.1:6000   # 90 ms RTT, ±10 ms jitter, 3 % loss
```

## Code map

| File | What it does |
|---|---|
| `src/identity.rs` | Key pair generation, fingerprints, storage (key file is 0600) |
| `src/pinning.rs` | rustls verifiers that accept only pinned fingerprints (both directions) |
| `src/transport.rs` | QUIC/TLS config: TLS 1.3 only, post-quantum hybrid key exchange (X25519MLKEM768), BBR, timeouts |
| `src/proto.rs` | Wire messages: sticks, telemetry, commands, rendezvous signalling |
| `src/rendezvous.rs` | Registry keyed by *proven* fingerprint, peer introduction, punch requests |
| `src/drone.rs` | Accepts pilots, control lock, 50 Hz flight loop, telemetry, NAT punching |
| `src/sim.rs` | Kinematic multirotor model, flight-mode state machine, failsafe |
| `src/pilot.rs` | `Link`: candidate racing, auto-reconnect, 50 Hz uplink, RTT stats |
| `src/main.rs` | CLI: `keygen`, `rendezvous`, `drone`, `pilot` |
| `tests/e2e.rs` | Rendezvous flight + failsafe, intruder pilot, impostor drone, control lock, reconnect |
| `examples/netem.rs` | UDP latency/jitter/loss relay for testing |

## Security model

* **Compromised rendezvous server:** can refuse service or log who connects, but
  cannot impersonate the drone or pilot (end-to-end key pinning).
* **Network attacker:** sees encrypted QUIC only; cannot inject or replay
  commands (TLS 1.3 + QUIC packet protection).
* **Stolen pilot laptop:** remove its fingerprint from the drone's `--allow-pilot`
  list. Protect `key.der`; it is the pilot's credential.
* Malformed or out-of-range input is sanitised (NaN or out-of-range stick values are clamped or zeroed).

## Known limitations / next steps

* **Simulator only.** `sim.rs` stands in for the flight controller. Next step:
  a MAVLink bridge (e.g. the `mavlink` crate) to PX4/ArduPilot that maps
  `Sticks` → `MANUAL_CONTROL` / velocity setpoints and fills `Telemetry` from
  `GLOBAL_POSITION_INT`, `SYS_STATUS`, `HEARTBEAT`. Keep the PX4/ArduPilot
  RC-loss / data-link-loss failsafes enabled as a second layer.
* **Symmetric NAT / carrier-grade NAT** (common on some mobile carriers) can
  defeat hole punching. Next step: a relay fallback (a UDP forwarder on the
  rendezvous VPS — traffic stays end-to-end encrypted), or a public IP or VPN
  (WireGuard/Tailscale) for the drone.
* Hole punching was tested on one host (loopback + LAN address candidates); it has not been tested across real NATs yet.
* IPv4 only for discovery; video is not carried yet (add a separate datagram
  flow or a parallel WebRTC/RTP stream).
* Rendezvous has no rate limiting yet; put it behind a firewall rule or add a
  per-IP limit before exposing it widely.
* Flying beyond visual line of sight over the internet needs authorisation in
  most countries (FAA Part 107 waiver, EASA specific category, etc.).
