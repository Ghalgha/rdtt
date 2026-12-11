use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, RwLock};
use std::thread;
use std::time::Duration;

pub const MAX_RETRANSMISSION_INTERVAL: Duration = Duration::from_millis(1600);

#[derive(Clone, Debug)]
pub struct TransactionResult {
    pub message: Option<Vec<u8>>,
    pub from: Option<SocketAddr>,
    pub retries: usize,
    pub error: Option<String>,
}

#[derive(Clone, Debug)]
pub struct TransactionConfig {
    pub key: String,
    pub raw: Vec<u8>,
    pub to: SocketAddr,
    pub interval: Duration,
    pub ignore_result: bool,
}

pub struct Transaction {
    pub key: String,
    pub raw: Vec<u8>,
    pub to: SocketAddr,
    retries: Mutex<usize>,
    interval: Mutex<Duration>,
    timer_generation: AtomicUsize,
    sender: Mutex<Option<mpsc::SyncSender<TransactionResult>>>,
    receiver: Mutex<Option<mpsc::Receiver<TransactionResult>>>,
}

impl Transaction {
    pub fn new(config: TransactionConfig) -> Arc<Self> {
        let (sender, receiver) = if config.ignore_result {
            (None, None)
        } else {
            let (tx, rx) = mpsc::sync_channel(0);
            (Some(tx), Some(rx))
        };
        Arc::new(Self {
            key: config.key,
            raw: config.raw,
            to: config.to,
            retries: Mutex::new(0),
            interval: Mutex::new(config.interval),
            timer_generation: AtomicUsize::new(0),
            sender: Mutex::new(sender),
            receiver: Mutex::new(receiver),
        })
    }

    /// Starts one Pion-style retransmission timer. The caller is responsible
    /// for retransmitting the request and starting the next timer in callback.
    pub fn start_retransmission_timer(
        self: &Arc<Self>,
        on_timeout: Arc<dyn Fn(String, usize) + Send + Sync + 'static>,
    ) {
        let transaction = Arc::clone(self);
        let generation = transaction.timer_generation.fetch_add(1, Ordering::AcqRel) + 1;
        thread::spawn(move || {
            let interval = *transaction.interval.lock().unwrap_or_else(|e| e.into_inner());
            thread::sleep(interval);
            if transaction.timer_generation.load(Ordering::Acquire) != generation {
                return;
            }
            let retries = {
                let mut count = transaction.retries.lock().unwrap_or_else(|e| e.into_inner());
                *count += 1;
                *count
            };
            {
                let mut current = transaction.interval.lock().unwrap_or_else(|e| e.into_inner());
                *current = (*current * 2).min(MAX_RETRANSMISSION_INTERVAL);
            }
            if transaction.timer_generation.load(Ordering::Acquire) == generation {
                on_timeout(transaction.key.clone(), retries);
            }
        });
    }

    pub fn stop_retransmission_timer(&self) {
        self.timer_generation.fetch_add(1, Ordering::AcqRel);
    }

    pub fn write_result(&self, result: TransactionResult) -> bool {
        let sender = self.sender.lock().unwrap_or_else(|e| e.into_inner()).clone();
        match sender {
            Some(sender) => sender.send(result).is_ok(),
            None => false,
        }
    }

    pub fn wait_for_result_until(&self, deadline: Option<std::time::Instant>) -> TransactionResult {
        self.wait_for_result_until_cancelled(deadline, None)
    }

    pub fn wait_for_result_until_cancelled(
        &self,
        deadline: Option<std::time::Instant>,
        cancellation: Option<&tokio_util::sync::CancellationToken>,
    ) -> TransactionResult {
        let receiver = self.receiver.lock().unwrap_or_else(|e| e.into_inner()).take();
        match receiver {
            Some(receiver) => {
                if deadline.is_none() && cancellation.is_none() {
                    return receiver.recv().unwrap_or(TransactionResult {
                        message: None,
                        from: None,
                        retries: self.retries(),
                        error: Some("transaction closed".into()),
                    });
                }
                loop {
                    if cancellation.is_some_and(|token| token.is_cancelled()) {
                        return TransactionResult {
                            message: None,
                            from: None,
                            retries: self.retries(),
                            error: Some("context canceled".into()),
                        };
                    }
                    let now = std::time::Instant::now();
                    let remaining = match deadline {
                        Some(end) if now >= end => {
                            return TransactionResult {
                                message: None,
                                from: None,
                                retries: self.retries(),
                                error: Some("write deadline exceeded".into()),
                            };
                        }
                        Some(end) => end.saturating_duration_since(now),
                        None => Duration::from_millis(50),
                    };
                    let wait = if cancellation.is_some() {
                        remaining.min(Duration::from_millis(50))
                    } else {
                        remaining
                    };
                    match receiver.recv_timeout(wait) {
                        Ok(result) => return result,
                        Err(mpsc::RecvTimeoutError::Disconnected) => {
                            return TransactionResult {
                                message: None,
                                from: None,
                                retries: self.retries(),
                                error: Some("transaction closed".into()),
                            };
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => {
                            if deadline.is_some_and(|end| std::time::Instant::now() >= end) {
                                return TransactionResult {
                                    message: None,
                                    from: None,
                                    retries: self.retries(),
                                    error: Some("write deadline exceeded".into()),
                                };
                            }
                        }
                    }
                }
            }
            None => TransactionResult {
                message: None,
                from: None,
                retries: self.retries(),
                error: Some("result requested for transaction without result channel".into()),
            },
        }
    }

    pub fn wait_for_result(&self) -> TransactionResult {
        self.wait_for_result_until(None)
    }

    pub fn close(&self) {
        self.stop_retransmission_timer();
        self.sender.lock().unwrap_or_else(|e| e.into_inner()).take();
    }

    pub fn retries(&self) -> usize {
        *self.retries.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[derive(Default)]
pub struct TransactionMap {
    entries: RwLock<HashMap<String, Arc<Transaction>>>,
}

impl TransactionMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, key: String, transaction: Arc<Transaction>) {
        self.entries.write().unwrap_or_else(|e| e.into_inner()).insert(key, transaction);
    }

    pub fn find(&self, key: &str) -> Option<Arc<Transaction>> {
        self.entries.read().unwrap_or_else(|e| e.into_inner()).get(key).cloned()
    }

    pub fn delete(&self, key: &str) {
        self.entries.write().unwrap_or_else(|e| e.into_inner()).remove(key);
    }

    pub fn close_and_delete_all(&self) {
        let mut entries = self.entries.write().unwrap_or_else(|e| e.into_inner());
        for (_, transaction) in entries.drain() {
            transaction.close();
        }
    }

    pub fn size(&self) -> usize {
        self.entries.read().unwrap_or_else(|e| e.into_inner()).len()
    }
}



#[cfg(test)]
mod cancellation_tests {
    use super::*;

    #[test]
    fn transaction_wait_stops_when_cancelled() {
        let transaction = Transaction::new(TransactionConfig {
            key: "test".into(),
            raw: Vec::new(),
            to: "127.0.0.1:3478".parse().unwrap(),
            interval: Duration::from_millis(200),
            ignore_result: false,
        });
        let cancellation = tokio_util::sync::CancellationToken::new();
        cancellation.cancel();
        let result = transaction.wait_for_result_until_cancelled(None, Some(&cancellation));
        assert_eq!(result.error.as_deref(), Some("context canceled"));
    }
}
