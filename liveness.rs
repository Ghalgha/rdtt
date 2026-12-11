use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::time::{Duration, Instant};
use std::io::Write;


pub const KEEPALIVE_PONG: [u8; 1] = [0xFF];

pub fn answer_keepalive<W: Write>(conn: &mut W, packet_len: usize) {
    if packet_len < 2 {
        return;
    }
    let _ = conn.write(&KEEPALIVE_PONG);
}

pub const LIVENESS_TICK: Duration = Duration::from_secs(1);
pub const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(5);
pub const LIVENESS_TIMEOUT: Duration = Duration::from_secs(15);
pub const KEEPALIVE_INTERVAL_SLEEP: Duration = Duration::from_secs(20);
pub const LIVENESS_TIMEOUT_SLEEP: Duration = Duration::from_secs(60);
pub const LIVENESS_WAKE_WINDOW: Duration = Duration::from_secs(5);
pub const LIVENESS_FREEZE_GAP: Duration = Duration::from_secs(5);

pub static LOW_POWER_MODE: AtomicBool = AtomicBool::new(false);
pub static SERVER_ANSWERS_KEEPALIVE: AtomicBool = AtomicBool::new(false);

pub struct SessionLiveness {
    last_rx: AtomicI64,
    pong_seen: &'static AtomicBool,
}

impl SessionLiveness {
    pub fn new(now_ms: i64) -> Self {
        Self::new_shared(now_ms, &SERVER_ANSWERS_KEEPALIVE)
    }

    pub fn new_shared(now_ms: i64, pong_seen: &'static AtomicBool) -> Self {
        Self { last_rx: AtomicI64::new(now_ms), pong_seen }
    }

    pub fn note_rx(&self, now_ms: i64) {
        self.last_rx.store(now_ms, Ordering::SeqCst);
    }

    pub fn note_pong(&self, now_ms: i64) {
        self.pong_seen.store(true, Ordering::SeqCst);
        self.note_rx(now_ms);
    }

    pub fn grace(&self, now_ms: i64, timeout: Duration) {
        let floor = now_ms.saturating_sub((timeout - LIVENESS_WAKE_WINDOW).as_millis() as i64);
        loop {
            let current = self.last_rx.load(Ordering::SeqCst);
            if current >= floor || self.last_rx.compare_exchange(current, floor, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
                return;
            }
        }
    }

    pub fn silent_for(&self, now_ms: i64, timeout: Duration) -> (i64, bool) {
        let silent = now_ms - self.last_rx.load(Ordering::SeqCst);
        let dead = self.pong_seen.load(Ordering::SeqCst)
            && silent > timeout.as_millis() as i64;
        (silent, dead)
    }

    pub fn last_rx_ms(&self) -> i64 {
        self.last_rx.load(Ordering::SeqCst)
    }
}

pub struct LivenessPlanner {
    liveness: std::sync::Arc<SessionLiveness>,
    last_tick: Instant,
    next_keepalive: Instant,
    was_sleeping: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LivenessStep {
    pub send_keepalive: bool,
    pub dead: bool,
    pub silent: i64,
    pub woke: bool,
}

impl LivenessPlanner {
    pub fn new(liveness: SessionLiveness, now: Instant) -> Self {
        Self::new_arc(std::sync::Arc::new(liveness), now)
    }

    pub fn new_arc(liveness: std::sync::Arc<SessionLiveness>, now: Instant) -> Self {
        Self {
            liveness,
            last_tick: now,
            next_keepalive: now + KEEPALIVE_INTERVAL,
            was_sleeping: false,
        }
    }

    pub fn liveness(&self) -> &SessionLiveness {
        self.liveness.as_ref()
    }

    pub fn step(&mut self, now: Instant, wall_now_ms: i64, sleeping: bool) -> LivenessStep {
        let (timeout, interval) = if sleeping {
            (LIVENESS_TIMEOUT_SLEEP, KEEPALIVE_INTERVAL_SLEEP)
        } else {
            (LIVENESS_TIMEOUT, KEEPALIVE_INTERVAL)
        };
        let froze = now.saturating_duration_since(self.last_tick) > LIVENESS_FREEZE_GAP;
        let screen_on = self.was_sleeping && !sleeping;
        self.last_tick = now;
        self.was_sleeping = sleeping;

        let mut step = LivenessStep::default();
        if froze || screen_on {
            self.liveness.grace(wall_now_ms, timeout);
            self.next_keepalive = now;
            step.woke = true;
        }

        (step.silent, step.dead) = self.liveness.silent_for(wall_now_ms, timeout);
        if step.dead {
            return step;
        }
        if now >= self.next_keepalive {
            step.send_keepalive = true;
            self.next_keepalive = now + interval;
        }
        step
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    struct Sim {
        now: i64,
        start: i64,
        monotonic_start: Instant,
        planner: LivenessPlanner,
        sent: Vec<i64>,
    }

    impl Sim {
        fn new() -> Self {
            Self::new_shared(Box::leak(Box::new(AtomicBool::new(false))))
        }

        fn new_shared(shared: &'static AtomicBool) -> Self {
            let now = 1_000_000_000i64;
            let monotonic_start = Instant::now();
            Self {
                now,
                start: now,
                monotonic_start,
                planner: LivenessPlanner::new(SessionLiveness::new_shared(now, shared), monotonic_start),
                sent: Vec::new(),
            }
        }

        fn run(&mut self, duration: Duration, sleeping: bool, answer: bool) -> Option<Duration> {
            let end = self.now + duration.as_millis() as i64;
            while self.now < end {
                self.now += LIVENESS_TICK.as_millis() as i64;
                let monotonic_now = self.monotonic_start + Duration::from_millis((self.now - self.start) as u64);
                let step = self.planner.step(monotonic_now, self.now, sleeping);
                if step.dead {
                    return Some(Duration::from_millis((self.now - self.start) as u64));
                }
                if step.send_keepalive {
                    self.sent.push(self.now - self.start);
                    if answer {
                        self.planner.liveness().note_pong(self.now);
                    }
                }
            }
            None
        }

        fn freeze(&mut self, duration: Duration) {
            self.now += duration.as_millis() as i64;
        }

        fn keepalives_between(&self, from: Duration, to: Duration) -> usize {
            self.sent.iter().filter(|&&at| at > from.as_millis() as i64 && at <= to.as_millis() as i64).count()
        }
    }

    #[test]
    fn old_server_never_kills() {
        let mut s = Sim::new();
        assert_eq!(s.run(Duration::from_secs(600), false, false), None);
    }

    #[test]
    fn awake_detects_death_in_15s() {
        let mut s = Sim::new();
        s.run(Duration::from_secs(30), false, true);
        assert_eq!(s.keepalives_between(Duration::ZERO, Duration::from_secs(30)), 6);
        let start = s.now - s.start;
        let dead = s.run(Duration::from_secs(60), false, false).unwrap();
        assert!(dead.as_millis() as i64 - start <= 16_000);
    }

    #[test]
    fn screen_off_keepalives_rarely_and_tolerates_60s() {
        let mut s = Sim::new();
        s.run(Duration::from_secs(10), false, true);
        let start = s.now - s.start;
        assert_eq!(s.run(Duration::from_secs(120), true, true), None);
        let count = s.keepalives_between(Duration::from_millis(start as u64), Duration::from_millis((start + 120_000) as u64));
        assert!((5..=7).contains(&count));
        let from = s.now - s.start;
        let dead = s.run(Duration::from_secs(180), true, false).unwrap();
        assert!((45_000..=62_000).contains(&(dead.as_millis() as i64 - from)));
    }

    #[test]
    fn screen_on_checks_immediately() {
        let mut s = Sim::new();
        s.run(Duration::from_secs(10), false, true);
        s.run(Duration::from_secs(15), true, true);
        let on = s.now - s.start;
        assert_eq!(s.run(Duration::from_secs(30), false, true), None);
        assert_eq!(s.keepalives_between(Duration::from_millis(on as u64), Duration::from_millis((on + 1_000) as u64)), 1);
    }

    #[test]
    fn screen_on_dead_flow_dropped_fast() {
        let mut s = Sim::new();
        s.run(Duration::from_secs(10), false, true);
        s.run(Duration::from_secs(40), true, false);
        let on = s.now - s.start;
        let dead = s.run(Duration::from_secs(30), false, false).unwrap();
        assert!(dead.as_millis() as i64 - on <= 7_000);
    }

    #[test]
    fn survives_process_freeze() {
        let mut s = Sim::new();
        s.run(Duration::from_secs(10), false, true);
        s.freeze(Duration::from_secs(600));
        let thaw = s.now - s.start;
        assert_eq!(s.run(Duration::from_secs(30), false, true), None);
        assert_eq!(s.keepalives_between(Duration::from_millis(thaw as u64), Duration::from_millis((thaw + 1_000) as u64)), 1);
    }

    #[test]
    fn freeze_dead_flow_dropped_fast() {
        for sleeping in [false, true] {
            let mut s = Sim::new();
            s.run(Duration::from_secs(10), sleeping, true);
            s.freeze(Duration::from_secs(600));
            let thaw = s.now - s.start;
            let dead = s.run(Duration::from_secs(60), sleeping, false).unwrap();
            assert!(dead.as_millis() as i64 - thaw <= 7_000);
        }
    }

    #[test]
    fn data_keeps_alive() {
        let mut s = Sim::new();
        s.run(Duration::from_secs(10), false, true);
        for _ in 0..60 {
            s.planner.liveness().note_rx(s.now);
            assert_eq!(s.run(Duration::from_secs(3), false, false), None);
        }
    }

    #[test]
    fn fresh_session_covered_by_earlier_pong() {
        let shared = Box::leak(Box::new(AtomicBool::new(false)));
        let mut old = Sim::new_shared(shared);
        old.run(Duration::from_secs(10), false, true);
        let mut fresh = Sim::new_shared(shared);
        let dead = fresh.run(Duration::from_secs(60), false, false).unwrap();
        assert!(dead <= Duration::from_secs(16));
    }

    #[test]
    fn clock_moving_backwards_keeps_negative_silence() {
        let t0 = 1_000_000i64;
        let l = SessionLiveness::new_shared(
            t0,
            Box::leak(Box::new(AtomicBool::new(true))),
        );
        let (silent, dead) = l.silent_for(t0 - 5_000, LIVENESS_TIMEOUT);
        assert_eq!(silent, -5_000);
        assert!(!dead);
    }

    #[test]
    fn grace_never_shortens_window() {
        let t0 = 1_000_000i64;
        let l = SessionLiveness::new_shared(t0, Box::leak(Box::new(AtomicBool::new(false))));
        l.note_pong(t0);
        l.grace(t0 + 1_000, LIVENESS_TIMEOUT);
        assert_eq!(l.last_rx_ms(), t0);
    }
}
