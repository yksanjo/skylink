use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use skylink::pilot::status_line;
use skylink::{
    net, Command, CommandReply, DroneConfig, DroneNode, Fingerprint, FlightMode, Identity, Link,
    PilotConfig, RendezvousServer, RendezvousTarget, Route, Sticks,
};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::time::sleep;
use tracing::info;

#[derive(Parser)]
#[command(
    name = "skylink",
    version,
    about = "Secure low-latency P2P pilot <-> drone link"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create an identity (key pair) and print its fingerprint.
    Keygen {
        /// Directory to store cert.der / key.der in.
        #[arg(long)]
        out: PathBuf,
    },
    /// Run the rendezvous server (needs a public IP; never carries flight traffic).
    Rendezvous {
        #[arg(long)]
        id: PathBuf,
        #[arg(long, default_value = "0.0.0.0:4433")]
        bind: SocketAddr,
    },
    /// Run a (simulated) drone.
    Drone {
        #[arg(long)]
        id: PathBuf,
        #[arg(long, default_value = "0.0.0.0:5000")]
        bind: SocketAddr,
        /// Fingerprint of a pilot allowed to fly this drone (repeatable).
        #[arg(long = "allow-pilot", required = true)]
        allow_pilot: Vec<Fingerprint>,
        /// Rendezvous server host:port, for reachability behind NAT.
        #[arg(long, requires = "rendezvous_fp")]
        rendezvous: Option<String>,
        #[arg(long)]
        rendezvous_fp: Option<Fingerprint>,
        /// Home position "lat,lon".
        #[arg(long)]
        home: Option<String>,
    },
    /// Run the pilot / ground station.
    Pilot {
        #[arg(long)]
        id: PathBuf,
        /// Fingerprint of the drone to fly.
        #[arg(long)]
        drone_fp: Fingerprint,
        /// Connect directly to this host:port.
        #[arg(long, conflicts_with = "rendezvous")]
        drone_addr: Option<String>,
        /// Find the drone through this rendezvous server.
        #[arg(long, requires = "rendezvous_fp")]
        rendezvous: Option<String>,
        #[arg(long)]
        rendezvous_fp: Option<Fingerprint>,
        #[arg(long, default_value = "0.0.0.0:0")]
        bind: SocketAddr,
        /// Run a scripted flight instead of the interactive console.
        #[arg(long)]
        script: Option<Script>,
        /// Stick input rate.
        #[arg(long, default_value_t = 50)]
        control_hz: u32,
        /// Status line interval in ms (0 = off).
        #[arg(long, default_value_t = 1000)]
        status_ms: u64,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum Script {
    /// Arm, take off, fly a pattern, simulate a link dropout, return home.
    Demo,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,quinn=warn,rustls=warn".into()),
        )
        .with_writer(std::io::stderr)
        .init();

    match Cli::parse().cmd {
        Cmd::Keygen { out } => {
            let (id, created) = Identity::load_or_generate(&out)?;
            if !created {
                eprintln!("identity already exists in {}", out.display());
            }
            println!("{}", id.fingerprint);
        }
        Cmd::Rendezvous { id, bind } => {
            let id = load_identity(&id)?;
            let server = RendezvousServer::bind(&id, bind)?;
            info!(addr = %server.local_addr()?, fingerprint = %id.fingerprint, "rendezvous server up");
            tokio::select! {
                r = server.serve() => r?,
                _ = tokio::signal::ctrl_c() => {}
            }
        }
        Cmd::Drone {
            id,
            bind,
            allow_pilot,
            rendezvous,
            rendezvous_fp,
            home,
        } => {
            let id = load_identity(&id)?;
            let mut cfg = DroneConfig::new(bind, allow_pilot);
            if let (Some(addr), Some(fp)) = (rendezvous, rendezvous_fp) {
                cfg.rendezvous = Some(RendezvousTarget {
                    addr: net::resolve(&addr).await?,
                    fingerprint: fp,
                });
            }
            if let Some(home) = home {
                let (lat, lon) = home.split_once(',').context("--home must be lat,lon")?;
                cfg.sim.home_lat = lat.trim().parse().context("bad latitude")?;
                cfg.sim.home_lon = lon.trim().parse().context("bad longitude")?;
            }
            let node = DroneNode::start(&id, cfg).await?;
            info!(addr = %node.local_addr()?, fingerprint = %id.fingerprint, "drone up, waiting for pilot");
            tokio::signal::ctrl_c().await?;
        }
        Cmd::Pilot {
            id,
            drone_fp,
            drone_addr,
            rendezvous,
            rendezvous_fp,
            bind,
            script,
            control_hz,
            status_ms,
        } => {
            let id = load_identity(&id)?;
            let route = match (drone_addr, rendezvous, rendezvous_fp) {
                (Some(a), _, _) => Route::Direct(net::resolve(&a).await?),
                (None, Some(a), Some(fp)) => Route::Rendezvous(RendezvousTarget {
                    addr: net::resolve(&a).await?,
                    fingerprint: fp,
                }),
                _ => bail!("give either --drone-addr or --rendezvous + --rendezvous-fp"),
            };
            let link = Link::start(
                &id,
                PilotConfig {
                    bind,
                    drone: drone_fp,
                    route,
                    control_hz,
                },
            )
            .await?;
            if status_ms > 0 {
                tokio::spawn(status_printer(
                    link.clone(),
                    Duration::from_millis(status_ms),
                ));
            }
            let result = match script {
                Some(Script::Demo) => demo(&link).await,
                None => console(&link).await,
            };
            if let Some(r) = link.rtt_stats() {
                println!(
                    "\nlatency (pilot->drone->pilot, {} samples): min {:.2} ms  p50 {:.2} ms  p95 {:.2} ms  max {:.2} ms",
                    r.samples, r.min, r.p50, r.p95, r.max
                );
            }
            link.shutdown().await;
            result?;
        }
    }
    Ok(())
}

fn load_identity(dir: &Path) -> Result<Identity> {
    let (id, created) = Identity::load_or_generate(dir)?;
    if created {
        info!(dir = %dir.display(), fingerprint = %id.fingerprint, "generated new identity");
    }
    Ok(id)
}

async fn status_printer(link: Link, every: Duration) {
    loop {
        sleep(every).await;
        if let Some(t) = link.telemetry() {
            println!("{}", status_line(&t, link.rtt_stats()));
        }
    }
}

async fn cmd(link: &Link, c: Command) -> Result<FlightMode> {
    match link.command(c.clone()).await? {
        CommandReply::Ok { mode } => {
            println!(">> {c:?}: ok, mode {mode:?}");
            Ok(mode)
        }
        CommandReply::Rejected(why) => bail!("{c:?} rejected: {why}"),
    }
}

async fn demo(link: &Link) -> Result<()> {
    println!(">> waiting for link …");
    link.wait_connected(Duration::from_secs(30)).await?;
    link.wait_for(Duration::from_secs(5), |_| true).await?;

    cmd(link, Command::Arm).await?;
    cmd(link, Command::Takeoff { alt_m: 15.0 }).await?;
    link.wait_for(Duration::from_secs(20), |t| t.mode == FlightMode::Manual)
        .await?;

    println!(">> forward flight, 4 s");
    link.set_sticks(Sticks {
        pitch: 0.6,
        ..Default::default()
    });
    sleep(Duration::from_secs(4)).await;

    println!(">> banking turn, 4 s");
    link.set_sticks(Sticks {
        pitch: 0.4,
        yaw: 0.5,
        ..Default::default()
    });
    sleep(Duration::from_secs(4)).await;

    println!(">> sticks centred, hovering");
    link.set_sticks(Sticks::default());
    sleep(Duration::from_secs(2)).await;

    println!(">> simulating a 1.5 s uplink dropout (drone should hover, then recover)");
    link.pause_uplink(true);
    let held = link
        .wait_for(Duration::from_secs(2), |t| t.mode == FlightMode::Hold)
        .await
        .is_ok();
    sleep(Duration::from_millis(1000)).await;
    link.pause_uplink(false);
    link.wait_for(Duration::from_secs(3), |t| t.mode == FlightMode::Manual)
        .await?;
    println!(
        ">> failsafe {}; control restored",
        if held {
            "engaged (Hold)"
        } else {
            "did NOT engage"
        }
    );

    cmd(link, Command::ReturnHome).await?;
    let t = link
        .wait_for(Duration::from_secs(120), |t| t.mode == FlightMode::Disarmed)
        .await?;
    println!(
        ">> landed and disarmed, {:.1} m from home, battery {:.1}%",
        t.dist_home_m, t.battery_pct
    );
    if !held {
        bail!("failsafe did not engage during dropout");
    }
    Ok(())
}

const HELP: &str = "commands:
  arm | disarm | takeoff [alt] | land | rth | hold | resume
  sticks <roll> <pitch> <throttle> <yaw>   (each -1..1, held until changed)
  center                                   (all sticks to 0)
  drop <ms>                                (pause uplink to test failsafe)
  status | help | quit";

async fn console(link: &Link) -> Result<()> {
    println!("{HELP}");
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    while let Some(line) = lines.next_line().await? {
        let parts: Vec<&str> = line.split_whitespace().collect();
        let Some(&verb) = parts.first() else { continue };
        let num = |i: usize, default: f32| -> Result<f32> {
            parts
                .get(i)
                .map_or(Ok(default), |s| s.parse().context("not a number"))
        };
        let res: Result<()> = async {
            match verb {
                "arm" => cmd(link, Command::Arm).await.map(drop),
                "disarm" => cmd(link, Command::Disarm).await.map(drop),
                "takeoff" => cmd(
                    link,
                    Command::Takeoff {
                        alt_m: num(1, 10.0)?,
                    },
                )
                .await
                .map(drop),
                "land" => cmd(link, Command::Land).await.map(drop),
                "rth" => cmd(link, Command::ReturnHome).await.map(drop),
                "hold" => cmd(link, Command::Hold).await.map(drop),
                "resume" => cmd(link, Command::Resume).await.map(drop),
                "sticks" | "s" => {
                    link.set_sticks(Sticks {
                        roll: num(1, 0.0)?,
                        pitch: num(2, 0.0)?,
                        throttle: num(3, 0.0)?,
                        yaw: num(4, 0.0)?,
                    });
                    Ok(())
                }
                "center" | "c" => {
                    link.set_sticks(Sticks::default());
                    Ok(())
                }
                "drop" => {
                    let ms = num(1, 1000.0)? as u64;
                    link.pause_uplink(true);
                    sleep(Duration::from_millis(ms)).await;
                    link.pause_uplink(false);
                    Ok(())
                }
                "status" => {
                    match link.telemetry() {
                        Some(t) => println!("{}", status_line(&t, link.rtt_stats())),
                        None => println!("no telemetry yet"),
                    }
                    Ok(())
                }
                "help" | "?" => {
                    println!("{HELP}");
                    Ok(())
                }
                "quit" | "exit" | "q" => bail!("quit"),
                other => bail!("unknown command {other:?} (try help)"),
            }
        }
        .await;
        if let Err(e) = res {
            if e.to_string() == "quit" {
                break;
            }
            println!("!! {e:#}");
        }
    }
    Ok(())
}
