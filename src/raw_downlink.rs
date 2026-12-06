use std::io::Write;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::thread::{self, JoinHandle};

use crate::buffers::put_buf_2048;
use crate::server_runtime::{
    TOTAL_BYTES_TO_CLIENT, add_raw_downlink_bytes,
};

pub const DOWNLINK_MAX_DWELL_MS: i64 = 15;
pub const DOWNLINK_WORKER_BUF: usize = 256;

pub fn downlink_chunk_size_for(packet_size: usize) -> usize {
    if packet_size > 1100 {
        64
    } else if packet_size >= 701 {
        24
    } else if packet_size >= 301 {
        8
    } else if packet_size >= 101 {
        3
    } else {
        1
    }
}

pub struct DownlinkWorker {
    sender: Option<SyncSender<Vec<u8>>>,
    thread: Option<JoinHandle<()>>,
}

impl DownlinkWorker {
    pub fn new(mut connection: Box<dyn Write + Send>, device_id: String) -> Self {
        let (sender, receiver) = mpsc::sync_channel::<Vec<u8>>(DOWNLINK_WORKER_BUF);
        let thread = thread::spawn(move || {
            while let Ok(packet) = receiver.recv() {
                if connection.write(&packet).is_ok() {
                    TOTAL_BYTES_TO_CLIENT.fetch_add(packet.len() as i64, Ordering::Relaxed);
                    add_raw_downlink_bytes(&device_id, packet.len() as i64);
                }
                put_buf_2048(packet);
            }
        });
        Self {
            sender: Some(sender),
            thread: Some(thread),
        }
    }

    pub fn enqueue(&self, packet: Vec<u8>) -> bool {
        let Some(sender) = self.sender.as_ref() else {
            put_buf_2048(packet);
            return false;
        };
        match sender.try_send(packet) {
            Ok(()) => true,
            Err(TrySendError::Full(packet) | TrySendError::Disconnected(packet)) => {
                put_buf_2048(packet);
                false
            }
        }
    }

    pub fn stop(&mut self) {
        self.sender.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for DownlinkWorker {
    fn drop(&mut self) {
        self.stop();
    }
}
