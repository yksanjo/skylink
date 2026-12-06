//! Tiny UDP impairment relay for testing the link under bad network conditions
//! (no root / `tc` needed). Put it between pilot and drone:
//!
//!   cargo run --release --example netem -- 127.0.0.1:6000 127.0.0.1:5000 40 10 2
//!   skylink pilot ... --drone-addr 127.0.0.1:6000
//!
//! args: <listen> <target> <one-way delay ms> <jitter ms> <loss %>
//! Delay is applied in both directions, so RTT ≈ 2 × delay.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;

struct Rng(u64);
impl Rng {
    fn next_f64(&mut self) -> f64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 11) as f64 / (1u64 << 53) as f64
    }
}

#[derive(Clone, Copy)]
struct Impair {
    delay_ms: f64,
    jitter_ms: f64,
    loss: f64,
}

impl Impair {
    /// None = drop the packet, Some(d) = deliver after d.
    fn sample(&self, rng: &Mutex<Rng>) -> Option<Duration> {
        let mut r = rng.lock().unwrap();
        if r.next_f64() < self.loss {
            return None;
        }
        let j = (r.next_f64() * 2.0 - 1.0) * self.jitter_ms;
        Some(Duration::from_secs_f64(
            (self.delay_ms + j).max(0.0) / 1000.0,
        ))
    }
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let a: Vec<String> = std::env::args().collect();
    if a.len() != 6 {
        eprintln!("usage: netem <listen> <target> <delay_ms> <jitter_ms> <loss_pct>");
        std::process::exit(2);
    }
    let listen: SocketAddr = a[1].parse().expect("listen addr");
    let target: SocketAddr = a[2].parse().expect("target addr");
    let imp = Impair {
        delay_ms: a[3].parse().expect("delay"),
        jitter_ms: a[4].parse().expect("jitter"),
        loss: a[5].parse::<f64>().expect("loss") / 100.0,
    };
    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64
        | 1;
    let rng = Arc::new(Mutex::new(Rng(seed)));

    let front = Arc::new(UdpSocket::bind(listen).await?);
    let back = Arc::new(UdpSocket::bind("0.0.0.0:0").await?);
    back.connect(target).await?;
    let client: Arc<Mutex<Option<SocketAddr>>> = Arc::default();
    eprintln!(
        "netem {listen} -> {target}: {} ms ±{} ms each way, {}% loss",
        imp.delay_ms,
        imp.jitter_ms,
        imp.loss * 100.0
    );

    // pilot -> drone
    {
        let (front, back, client, rng) = (front.clone(), back.clone(), client.clone(), rng.clone());
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_535];
            loop {
                let Ok((n, from)) = front.recv_from(&mut buf).await else {
                    continue;
                };
                *client.lock().unwrap() = Some(from);
                if let Some(d) = imp.sample(&rng) {
                    let pkt = buf[..n].to_vec();
                    let back = back.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(d).await;
                        let _ = back.send(&pkt).await;
                    });
                }
            }
        });
    }

    // drone -> pilot
    let mut buf = vec![0u8; 65_535];
    loop {
        let Ok(n) = back.recv(&mut buf).await else {
            continue;
        };
        let Some(to) = *client.lock().unwrap() else {
            continue;
        };
        if let Some(d) = imp.sample(&rng) {
            let pkt = buf[..n].to_vec();
            let front = front.clone();
            tokio::spawn(async move {
                tokio::time::sleep(d).await;
                let _ = front.send_to(&pkt, to).await;
            });
        }
    }
}
