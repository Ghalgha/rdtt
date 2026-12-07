use std::sync::atomic::{AtomicI32, AtomicI64, Ordering};
use std::sync::mpsc::{RecvTimeoutError, Receiver};
use std::time::Duration;

pub struct Stats {
    pub total_bytes_up: AtomicI64,
    pub total_bytes_down: AtomicI64,
    pub active_connections: AtomicI32,
}

impl Stats {
    pub fn new() -> Self {
        Self {
            total_bytes_up: AtomicI64::new(0),
            total_bytes_down: AtomicI64::new(0),
            active_connections: AtomicI32::new(0),
        }
    }

    pub fn run_loop(&self, shutdown: Receiver<()>) {
        loop {
            match shutdown.recv_timeout(Duration::from_secs(3)) {
                Ok(()) | Err(RecvTimeoutError::Disconnected) => return,
                Err(RecvTimeoutError::Timeout) => {
                    let active = self.active_connections.load(Ordering::SeqCst);
                    let up = self.total_bytes_up.load(Ordering::SeqCst);
                    let down = self.total_bytes_down.load(Ordering::SeqCst);
                    let total_mb = (up + down) as f64 / (1024.0 * 1024.0);
                    let up_mb = up as f64 / (1024.0 * 1024.0);
                    let down_mb = down as f64 / (1024.0 * 1024.0);
                    let timestamp = chrono::Local::now().format("%Y/%m/%d %H:%M:%S");
                    eprintln!(
                        "{timestamp} [СТАТИСТИКА] Активных: {active} | Трафик: {total_mb:.2} МБ | ↓{down_mb:.2} МБ / ↑{up_mb:.2} МБ"
                    );
                }
            }
        }
    }
}

impl Default for Stats {
    fn default() -> Self {
        Self::new()
    }
}
