//! End-to-end tests over real QUIC sockets on localhost.

use anyhow::Result;
use skylink::*;
use std::time::Duration;
use tokio::time::sleep;

const LOCAL: &str = "127.0.0.1:0";

fn quiet_logs() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("warn")
        .with_test_writer()
        .try_init();
}

async fn rendezvous() -> Result<(Identity, RendezvousTarget)> {
    let id = Identity::generate()?;
    let server = RendezvousServer::bind(&id, LOCAL.parse()?)?;
    let target = RendezvousTarget {
        addr: server.local_addr()?,
        fingerprint: id.fingerprint,
    };
    tokio::spawn(server.serve());
    Ok((id, target))
}

async fn drone(
    allowed: Vec<Fingerprint>,
    rv: Option<RendezvousTarget>,
) -> Result<(Identity, DroneNode)> {
    let id = Identity::generate()?;
    let mut cfg = DroneConfig::new(LOCAL.parse()?, allowed);
    cfg.rendezvous = rv;
    let node = DroneNode::start(&id, cfg).await?;
    Ok((id, node))
}

async fn pilot(id: &Identity, drone: Fingerprint, route: Route) -> Result<Link> {
    Link::start(
        id,
        PilotConfig {
            bind: LOCAL.parse()?,
            drone,
            route,
            control_hz: 50,
        },
    )
    .await
}

fn ok(r: CommandReply) -> FlightMode {
    match r {
        CommandReply::Ok { mode } => mode,
        CommandReply::Rejected(e) => panic!("rejected: {e}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn fly_via_rendezvous_with_failsafe() -> Result<()> {
    quiet_logs();
    let (_rv_id, rv) = rendezvous().await?;
    let pilot_id = Identity::generate()?;
    let (drone_id, node) = drone(vec![pilot_id.fingerprint], Some(rv)).await?;

    let link = pilot(&pilot_id, drone_id.fingerprint, Route::Rendezvous(rv)).await?;
    link.wait_connected(Duration::from_secs(15)).await?;
    // The pilot's handshake can complete a moment before the drone's side.
    for _ in 0..100 {
        if node.controller().is_some() {
            break;
        }
        sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(node.controller(), Some(pilot_id.fingerprint));

    assert_eq!(ok(link.command(Command::Arm).await?), FlightMode::Idle);
    assert_eq!(
        ok(link.command(Command::Takeoff { alt_m: 8.0 }).await?),
        FlightMode::TakingOff
    );
    link.wait_for(Duration::from_secs(15), |t| t.mode == FlightMode::Manual)
        .await?;

    link.set_sticks(Sticks {
        pitch: 1.0,
        ..Default::default()
    });
    let t = link
        .wait_for(Duration::from_secs(5), |t| t.ground_speed() > 10.0)
        .await?;
    assert!(t.alt_m > 6.0);

    // Uplink dropout -> drone hovers; uplink back -> manual again.
    link.pause_uplink(true);
    link.wait_for(Duration::from_secs(2), |t| t.mode == FlightMode::Hold)
        .await?;
    link.pause_uplink(false);
    link.wait_for(Duration::from_secs(2), |t| t.mode == FlightMode::Manual)
        .await?;

    let rtt = link.rtt_stats().expect("latency samples");
    assert!(rtt.p50 < 20.0, "localhost p50 RTT {:.2} ms", rtt.p50);

    link.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_pilot_cannot_connect() -> Result<()> {
    quiet_logs();
    let owner = Identity::generate()?;
    let (drone_id, node) = drone(vec![owner.fingerprint], None).await?;

    let intruder = Identity::generate()?;
    let link = pilot(
        &intruder,
        drone_id.fingerprint,
        Route::Direct(node.local_addr()?),
    )
    .await?;
    let res = link.command(Command::Arm).await;
    assert!(res.is_err(), "intruder command must fail, got {res:?}");
    assert_eq!(node.mode(), FlightMode::Disarmed);
    assert_eq!(node.controller(), None);
    link.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn pilot_refuses_impostor_drone() -> Result<()> {
    quiet_logs();
    let pilot_id = Identity::generate()?;
    let (_impostor_id, impostor) = drone(vec![pilot_id.fingerprint], None).await?;

    let expected_drone = Identity::generate()?; // the drone we actually paired with
    let link = pilot(
        &pilot_id,
        expected_drone.fingerprint,
        Route::Direct(impostor.local_addr()?),
    )
    .await?;
    assert!(link.wait_connected(Duration::from_secs(3)).await.is_err());
    assert_eq!(impostor.controller(), None);
    link.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn control_lock_blocks_second_pilot() -> Result<()> {
    quiet_logs();
    let a = Identity::generate()?;
    let b = Identity::generate()?;
    let (drone_id, node) = drone(vec![a.fingerprint, b.fingerprint], None).await?;
    let addr = node.local_addr()?;

    let link_a = pilot(&a, drone_id.fingerprint, Route::Direct(addr)).await?;
    link_a.wait_connected(Duration::from_secs(5)).await?;
    sleep(Duration::from_millis(200)).await; // A's control stream is flowing

    let link_b = pilot(&b, drone_id.fingerprint, Route::Direct(addr)).await?;
    sleep(Duration::from_millis(500)).await;
    assert_eq!(
        node.controller(),
        Some(a.fingerprint),
        "A must keep the lock"
    );
    assert!(link_b.command(Command::Arm).await.is_err());
    assert_eq!(ok(link_a.command(Command::Arm).await?), FlightMode::Idle);

    // A goes silent -> its lock goes stale -> B may take over.
    link_a.shutdown().await;
    link_b.wait_connected(Duration::from_secs(10)).await?;
    sleep(Duration::from_millis(300)).await;
    assert_eq!(node.controller(), Some(b.fingerprint));
    link_b.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn reconnects_after_link_drop() -> Result<()> {
    quiet_logs();
    let p = Identity::generate()?;
    let (drone_id, node) = drone(vec![p.fingerprint], None).await?;
    let link = pilot(&p, drone_id.fingerprint, Route::Direct(node.local_addr()?)).await?;
    let first = link.wait_connected(Duration::from_secs(5)).await?;
    first.close(0u32.into(), b"simulated path failure");
    sleep(Duration::from_millis(100)).await;
    let second = link.wait_connected(Duration::from_secs(10)).await?;
    assert_ne!(first.stable_id(), second.stable_id());
    assert_eq!(ok(link.command(Command::Arm).await?), FlightMode::Idle);
    link.shutdown().await;
    Ok(())
}
