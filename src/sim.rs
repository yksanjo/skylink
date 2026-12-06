//! A simple kinematic multirotor simulator plus the flight-mode state machine
//! and link-loss failsafe. This is the part that will later be replaced by a
//! MAVLink bridge to a real flight controller (PX4 / ArduPilot); the failsafe
//! logic stays on the drone side either way.

use crate::proto::{Command, FlightMode, Sticks};
use std::time::Duration;

const EARTH_M_PER_DEG: f64 = 111_320.0;

#[derive(Debug, Clone)]
pub struct SimConfig {
    pub home_lat: f64,
    pub home_lon: f64,
    /// Max horizontal speed at full stick, m/s.
    pub max_h_speed: f64,
    /// Max climb / descent rate at full throttle stick, m/s.
    pub max_climb: f64,
    /// Max yaw rate at full yaw stick, deg/s.
    pub max_yaw_rate: f64,
    pub rth_alt: f64,
    pub rth_speed: f64,
    /// Full-battery flight time, minutes.
    pub flight_minutes: f64,
    /// No fresh control input for this long -> hover in place.
    pub hold_after: Duration,
    /// No fresh control input for this long -> return to home.
    pub rth_after: Duration,
}

impl Default for SimConfig {
    fn default() -> Self {
        Self {
            home_lat: 47.397_742,
            home_lon: 8.545_594,
            max_h_speed: 15.0,
            max_climb: 4.0,
            max_yaw_rate: 90.0,
            rth_alt: 20.0,
            rth_speed: 10.0,
            flight_minutes: 25.0,
            hold_after: Duration::from_millis(500),
            rth_after: Duration::from_secs(5),
        }
    }
}

pub struct SimDrone {
    pub cfg: SimConfig,
    pub mode: FlightMode,
    /// Position east / north / up relative to home, metres.
    pub pos: [f64; 3],
    pub vel: [f64; 3],
    pub heading_deg: f64,
    pub battery_pct: f64,
    target_alt: f64,
    held_by_failsafe: bool,
    /// Mode transitions since the caller last drained them (for logging).
    pub events: Vec<String>,
}

impl SimDrone {
    pub fn new(cfg: SimConfig) -> Self {
        Self {
            cfg,
            mode: FlightMode::Disarmed,
            pos: [0.0; 3],
            vel: [0.0; 3],
            heading_deg: 0.0,
            battery_pct: 100.0,
            target_alt: 0.0,
            held_by_failsafe: false,
            events: Vec::new(),
        }
    }

    pub fn airborne(&self) -> bool {
        self.pos[2] > 0.3
    }

    pub fn dist_home(&self) -> f64 {
        self.pos[0].hypot(self.pos[1])
    }

    pub fn lat_lon(&self) -> (f64, f64) {
        let lat = self.cfg.home_lat + self.pos[1] / EARTH_M_PER_DEG;
        let lon = self.cfg.home_lon
            + self.pos[0] / (EARTH_M_PER_DEG * self.cfg.home_lat.to_radians().cos());
        (lat, lon)
    }

    fn set_mode(&mut self, m: FlightMode, why: &str) {
        if m != self.mode {
            self.events
                .push(format!("{:?} -> {:?} ({why})", self.mode, m));
            self.mode = m;
        }
    }

    /// Apply a discrete pilot command.
    pub fn command(&mut self, cmd: &Command) -> Result<FlightMode, String> {
        use FlightMode::*;
        match *cmd {
            Command::Arm => match self.mode {
                Disarmed if self.battery_pct > 10.0 => self.set_mode(Idle, "pilot armed"),
                Disarmed => return Err("battery too low to arm".into()),
                _ => return Err("already armed".into()),
            },
            Command::Disarm => {
                if self.airborne() {
                    return Err("refusing to disarm in the air; use land".into());
                }
                self.set_mode(Disarmed, "pilot disarmed");
            }
            Command::Takeoff { alt_m } => {
                if self.mode != Idle {
                    return Err("must be armed and on the ground to take off".into());
                }
                let alt = if alt_m.is_finite() {
                    alt_m as f64
                } else {
                    10.0
                };
                self.target_alt = alt.clamp(2.0, 120.0);
                self.set_mode(TakingOff, "pilot takeoff");
            }
            Command::Land => {
                if !self.airborne() {
                    return Err("not airborne".into());
                }
                self.set_mode(Landing, "pilot land");
            }
            Command::ReturnHome => {
                if !self.airborne() {
                    return Err("not airborne".into());
                }
                self.set_mode(ReturnHome, "pilot RTH");
            }
            Command::Hold => {
                if !self.airborne() {
                    return Err("not airborne".into());
                }
                self.held_by_failsafe = false;
                self.set_mode(Hold, "pilot hold");
            }
            Command::Resume => {
                if self.airborne() && matches!(self.mode, Hold | ReturnHome | Landing | TakingOff) {
                    self.held_by_failsafe = false;
                    self.set_mode(Manual, "pilot resumed control");
                } else {
                    return Err("nothing to resume".into());
                }
            }
        }
        Ok(self.mode)
    }

    /// Advance the simulation by `dt` seconds.
    ///
    /// `sticks` is the latest pilot input; `link_age` is how long ago it
    /// arrived (`Duration::MAX` if never). Stale input is ignored.
    pub fn step(&mut self, dt: f64, sticks: Sticks, link_age: Duration) {
        use FlightMode::*;
        let link_ok = link_age < self.cfg.hold_after;
        let link_dead = link_age >= self.cfg.rth_after;
        let sticks = if link_ok { sticks } else { Sticks::default() };

        // ---- battery
        if self.mode != Disarmed {
            let drain = dt / (self.cfg.flight_minutes * 60.0) * 100.0;
            self.battery_pct = (self.battery_pct - drain).max(0.0);
        }
        if self.airborne() {
            if self.battery_pct < 5.0 && self.mode != Landing {
                self.set_mode(Landing, "critical battery");
            } else if self.battery_pct < 20.0 && matches!(self.mode, Manual | Hold | TakingOff) {
                self.set_mode(ReturnHome, "low battery");
            }
        }

        // ---- link-loss failsafe
        match self.mode {
            Manual if !link_ok => {
                self.held_by_failsafe = true;
                self.set_mode(Hold, "FAILSAFE: control link stale");
            }
            Hold if link_dead => {
                self.set_mode(ReturnHome, "FAILSAFE: control link lost");
            }
            Hold if self.held_by_failsafe && link_ok => {
                self.held_by_failsafe = false;
                self.set_mode(Manual, "control link restored");
            }
            Idle if link_dead => self.set_mode(Disarmed, "FAILSAFE: link lost on the ground"),
            _ => {}
        }

        // ---- velocity setpoint for the current mode
        let mut sp = [0.0f64; 3];
        let mut yaw_rate = 0.0;
        match self.mode {
            Disarmed | Idle => {
                self.vel = [0.0; 3];
                return;
            }
            TakingOff => {
                sp[2] = 2.5;
                if self.pos[2] >= self.target_alt - 0.3 {
                    self.set_mode(Manual, "takeoff complete");
                }
            }
            Manual => {
                let s = deadband(sticks, 0.05);
                let fwd = s.pitch as f64 * self.cfg.max_h_speed;
                let right = s.roll as f64 * self.cfg.max_h_speed;
                let h = self.heading_deg.to_radians();
                sp[0] = fwd * h.sin() + right * h.cos();
                sp[1] = fwd * h.cos() - right * h.sin();
                sp[2] = s.throttle as f64 * self.cfg.max_climb;
                yaw_rate = s.yaw as f64 * self.cfg.max_yaw_rate;
            }
            Hold => {}
            ReturnHome => {
                let dist = self.dist_home();
                if self.pos[2] < self.cfg.rth_alt - 0.5 && dist > 2.0 {
                    sp[2] = 3.0; // climb to a safe altitude first
                } else if dist > 1.0 {
                    let speed = (dist * 0.6).min(self.cfg.rth_speed);
                    sp[0] = -self.pos[0] / dist * speed;
                    sp[1] = -self.pos[1] / dist * speed;
                    self.heading_deg = (-self.pos[0]).atan2(-self.pos[1]).to_degrees();
                } else {
                    self.set_mode(Landing, "arrived home");
                }
            }
            Landing => {
                sp[2] = if self.pos[2] > 5.0 { -3.0 } else { -0.8 };
            }
        }

        // ---- first-order velocity response + integration
        let alpha = (dt / 0.35).min(1.0);
        for i in 0..3 {
            self.vel[i] += (sp[i] - self.vel[i]) * alpha;
            self.pos[i] += self.vel[i] * dt;
        }
        if self.pos[2] <= 0.0 {
            self.pos[2] = 0.0;
            self.vel[2] = self.vel[2].max(0.0);
            if self.mode == Landing {
                self.vel = [0.0; 3];
                self.set_mode(Disarmed, "landed");
            }
        }
        self.heading_deg = (self.heading_deg + yaw_rate * dt).rem_euclid(360.0);
    }
}

fn deadband(s: Sticks, d: f32) -> Sticks {
    let f = |v: f32| if v.abs() < d { 0.0 } else { v };
    Sticks {
        roll: f(s.roll),
        pitch: f(s.pitch),
        throttle: f(s.throttle),
        yaw: f(s.yaw),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DT: f64 = 0.02;

    fn run(d: &mut SimDrone, secs: f64, sticks: Sticks, link_age: impl Fn(f64) -> Duration) {
        let mut t = 0.0;
        while t < secs {
            d.step(DT, sticks, link_age(t));
            t += DT;
        }
    }

    fn fresh(_: f64) -> Duration {
        Duration::from_millis(20)
    }

    fn airborne_drone() -> SimDrone {
        let mut d = SimDrone::new(SimConfig::default());
        d.command(&Command::Arm).unwrap();
        d.command(&Command::Takeoff { alt_m: 10.0 }).unwrap();
        run(&mut d, 8.0, Sticks::default(), fresh);
        assert_eq!(d.mode, FlightMode::Manual);
        d
    }

    #[test]
    fn takeoff_and_fly_forward() {
        let mut d = airborne_drone();
        assert!((d.pos[2] - 10.0).abs() < 1.0, "alt {}", d.pos[2]);
        let stick = Sticks {
            pitch: 1.0,
            ..Default::default()
        };
        run(&mut d, 3.0, stick, fresh);
        // heading 0 = north
        assert!(d.vel[1] > 12.0, "north speed {}", d.vel[1]);
        assert!(d.pos[1] > 30.0);
    }

    #[test]
    fn link_loss_holds_then_returns_home_and_lands() {
        let mut d = airborne_drone();
        run(
            &mut d,
            3.0,
            Sticks {
                pitch: 1.0,
                ..Default::default()
            },
            fresh,
        );
        let lost_at = Duration::from_millis(20);
        // Link goes silent: age grows from now on.
        run(
            &mut d,
            1.0,
            Sticks {
                pitch: 1.0,
                ..Default::default()
            },
            |t| lost_at + Duration::from_secs_f64(t),
        );
        assert_eq!(d.mode, FlightMode::Hold);
        // 0.5 s into the hover from 15 m/s with a 0.35 s response: ~3.6 m/s.
        assert!(d.vel[1].abs() < 5.0, "should be braking, v={}", d.vel[1]);
        run(&mut d, 120.0, Sticks::default(), |t| {
            lost_at + Duration::from_secs_f64(1.0 + t)
        });
        assert_eq!(d.mode, FlightMode::Disarmed);
        assert!(d.dist_home() < 2.0, "landed {}m from home", d.dist_home());
        assert_eq!(d.pos[2], 0.0);
    }

    #[test]
    fn short_glitch_resumes_manual() {
        let mut d = airborne_drone();
        d.step(DT, Sticks::default(), Duration::from_millis(800));
        assert_eq!(d.mode, FlightMode::Hold);
        d.step(DT, Sticks::default(), Duration::from_millis(10));
        assert_eq!(d.mode, FlightMode::Manual);
    }

    #[test]
    fn cannot_disarm_in_air() {
        let mut d = airborne_drone();
        assert!(d.command(&Command::Disarm).is_err());
    }
}
