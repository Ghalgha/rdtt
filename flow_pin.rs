use crossbeam_channel::{Receiver, Sender, TrySendError, bounded};
use std::collections::HashMap;
use std::sync::Arc;

pub const PINNED_UDP_MAX: usize = 600;
pub const PINNED_FLOW_IDLE_MS: i64 = 30_000;
pub const PINNED_FLOW_MAX: usize = 4096;
pub const PINNED_SWEEP_EVERY_MS: i64 = 5_000;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct UdpFlowKey {
    pub src: [u8; 16],
    pub dst: [u8; 16],
    pub sport: u16,
    pub dport: u16,
}

pub struct WorkerSlot {
    pub id: usize,
    pub send_ch: Sender<Vec<u8>>,
    pub prio_ch: Sender<Vec<u8>>,
    send_rx: Receiver<Vec<u8>>,
    prio_rx: Receiver<Vec<u8>>,
}

impl WorkerSlot {
    pub fn new(id: usize, send_capacity: usize, priority_capacity: usize) -> Self {
        let (send_ch, send_rx) = bounded(send_capacity);
        let (prio_ch, prio_rx) = bounded(priority_capacity);
        Self { id, send_ch, prio_ch, send_rx, prio_rx }
    }

    pub fn try_recv_priority(&self) -> Option<Vec<u8>> {
        self.prio_rx.try_recv().ok()
    }

    pub fn try_recv(&self) -> Option<Vec<u8>> {
        self.send_rx.try_recv().ok()
    }

    pub fn queued(&self) -> usize {
        self.send_ch.len() + self.prio_ch.len()
    }

    pub fn recv_timeout_biased(&self, timeout: std::time::Duration) -> Option<Vec<u8>> {
        crossbeam_channel::select_biased! {
            recv(self.prio_rx) -> packet => packet.ok(),
            recv(self.send_rx) -> packet => packet.ok(),
            default(timeout) => None,
        }
    }
}

struct PinnedFlow {
    worker: Arc<WorkerSlot>,
    last_seen: i64,
}

#[derive(Default)]
pub struct FlowPinner {
    flows: HashMap<UdpFlowKey, PinnedFlow>,
    last_sweep: i64,
    rr: usize,
}

pub fn parse_udp_flow_key(pkt: &[u8]) -> Option<UdpFlowKey> {
    let mut key = UdpFlowKey { src: [0; 16], dst: [0; 16], sport: 0, dport: 0 };
    let version = pkt.first()? >> 4;
    match version {
        4 => {
            if pkt.len() < 20 { return None; }
            let ihl = usize::from(pkt[0] & 0x0f) * 4;
            if ihl < 20 || pkt[9] != 17 || pkt.len() < ihl + 8 { return None; }
            let fragment_offset = (u16::from(pkt[6]) & 0x1f) << 8 | u16::from(pkt[7]);
            if fragment_offset != 0 { return None; }
            key.src[..4].copy_from_slice(&pkt[12..16]);
            key.dst[..4].copy_from_slice(&pkt[16..20]);
            key.sport = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
            key.dport = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
            Some(key)
        }
        6 => {
            if pkt.len() < 48 || pkt[6] != 17 { return None; }
            key.src.copy_from_slice(&pkt[8..24]);
            key.dst.copy_from_slice(&pkt[24..40]);
            key.sport = u16::from_be_bytes([pkt[40], pkt[41]]);
            key.dport = u16::from_be_bytes([pkt[42], pkt[43]]);
            Some(key)
        }
        _ => None,
    }
}

impl FlowPinner {
    pub fn send(&mut self, workers: &[Arc<WorkerSlot>], pkt: Vec<u8>, now: i64) -> Result<(), Vec<u8>> {
        if pkt.len() > PINNED_UDP_MAX || workers.is_empty() { return Err(pkt); }
        let Some(key) = parse_udp_flow_key(&pkt) else { return Err(pkt); };

        if now - self.last_sweep >= PINNED_SWEEP_EVERY_MS { self.sweep(now); }

        let existing_worker = self.flows.get(&key).map(|flow| flow.worker.clone());
        let mut worker = match existing_worker {
            Some(worker) if workers.iter().any(|w| Arc::ptr_eq(w, &worker)) => worker,
            _ => {
                if self.flows.len() >= PINNED_FLOW_MAX {
                    self.sweep(now);
                    if self.flows.len() >= PINNED_FLOW_MAX { self.flows.clear(); }
                }
                self.least_loaded(workers)
            }
        };

        let packet = match try_send_worker(&worker, pkt) {
            Ok(()) => {
                self.flows.insert(key, PinnedFlow { worker, last_seen: now });
                return Ok(());
            }
            Err(packet) => packet,
        };
        let alternative = self.least_loaded(workers);
        if !Arc::ptr_eq(&alternative, &worker) {
            worker = alternative.clone();
            match try_send_worker(&alternative, packet) {
                Ok(()) => {
                    self.flows.insert(key, PinnedFlow { worker, last_seen: now });
                    return Ok(());
                }
                Err(packet) => {
                    self.flows.insert(key, PinnedFlow { worker, last_seen: now });
                    return Err(packet);
                }
            }
        }
        self.flows.insert(key, PinnedFlow { worker, last_seen: now });
        Err(packet)
    }

    fn least_loaded(&mut self, workers: &[Arc<WorkerSlot>]) -> Arc<WorkerSlot> {
        let n = workers.len();
        let start = self.rr % n;
        self.rr += 1;
        let mut best = workers[start].clone();
        let mut best_load = best.queued();
        for i in 1..n {
            if best_load == 0 { break; }
            let worker = &workers[(start + i) % n];
            let load = worker.queued();
            if load < best_load {
                best = worker.clone();
                best_load = load;
            }
        }
        best
    }

    fn sweep(&mut self, now: i64) {
        self.last_sweep = now;
        self.flows.retain(|_, flow| now - flow.last_seen <= PINNED_FLOW_IDLE_MS);
    }

    pub fn flow_count(&self) -> usize { self.flows.len() }
}

fn try_send_worker(worker: &WorkerSlot, pkt: Vec<u8>) -> Result<(), Vec<u8>> {
    let pkt = match worker.prio_ch.try_send(pkt) {
        Ok(()) => return Ok(()),
        Err(TrySendError::Full(pkt)) | Err(TrySendError::Disconnected(pkt)) => pkt,
    };
    worker.send_ch.try_send(pkt).map_err(|error| match error {
        TrySendError::Full(pkt) | TrySendError::Disconnected(pkt) => pkt,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4_packet(proto: u8, src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, size: usize) -> Vec<u8> {
        let mut pkt = vec![0; size];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(size as u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = proto;
        pkt[12..16].copy_from_slice(&src);
        pkt[16..20].copy_from_slice(&dst);
        pkt[20..22].copy_from_slice(&sport.to_be_bytes());
        pkt[22..24].copy_from_slice(&dport.to_be_bytes());
        pkt
    }

    fn ipv6_packet(sport: u16, dport: u16, size: usize) -> Vec<u8> {
        let mut pkt = vec![0; size];
        pkt[0] = 0x60;
        pkt[6] = 17;
        pkt[8] = 0xfd;
        pkt[24] = 0xfd;
        pkt[23] = 1;
        pkt[39] = 2;
        pkt[40..42].copy_from_slice(&sport.to_be_bytes());
        pkt[42..44].copy_from_slice(&dport.to_be_bytes());
        pkt
    }

    fn workers(n: usize) -> Vec<Arc<WorkerSlot>> {
        (0..n).map(|i| Arc::new(WorkerSlot::new(i, 8, 4))).collect()
    }

    fn drain(workers: &[Arc<WorkerSlot>]) {
        for worker in workers {
            while worker.try_recv_priority().is_some() {}
            while worker.try_recv().is_some() {}
        }
    }

    fn holding(workers: &[Arc<WorkerSlot>]) -> Option<usize> {
        workers.iter().find(|w| w.queued() > 0).map(|w| w.id)
    }

    const IP_A: [u8; 4] = [10, 70, 0, 2];
    const IP_B: [u8; 4] = [8, 8, 8, 8];

    #[test]
    fn parses_udp_flow_key_packets() {
        let k = parse_udp_flow_key(&ipv4_packet(17, IP_A, IP_B, 5000, 53, 60)).unwrap();
        assert_eq!((k.sport, k.dport, k.src[0], k.dst[0]), (5000, 53, 10, 8));
        assert!(parse_udp_flow_key(&ipv4_packet(6, IP_A, IP_B, 5000, 443, 60)).is_none());
        let mut fragment = ipv4_packet(17, IP_A, IP_B, 5000, 53, 60);
        fragment[7] = 10;
        assert!(parse_udp_flow_key(&fragment).is_none());
        let mut truncated = ipv4_packet(17, IP_A, IP_B, 1, 2, 24);
        truncated.truncate(22);
        assert!(parse_udp_flow_key(&truncated).is_none());
        let k6 = parse_udp_flow_key(&ipv6_packet(4000, 3478, 80)).unwrap();
        assert_eq!((k6.sport, k6.dport, k6.src[0]), (4000, 3478, 0xfd));
        assert!(parse_udp_flow_key(&[]).is_none());
    }

    #[test]
    fn flow_stays_on_one_worker_and_new_flows_spread() {
        let ws = workers(4);
        let mut p = FlowPinner::default();
        let game = ipv4_packet(17, IP_A, IP_B, 40000, 27015, 120);
        assert!(p.send(&ws, game.clone(), 1).is_ok());
        let first = holding(&ws).unwrap();
        assert_eq!(ws[first].prio_rx.len(), 1);
        for i in 0..20 {
            drain(&ws);
            assert!(p.send(&ws, game.clone(), 2 + i).is_ok());
            assert_eq!(holding(&ws), Some(first));
        }
        let mut used = std::collections::HashSet::new();
        for port in 1..=4 {
            drain(&ws);
            assert!(p.send(&ws, ipv4_packet(17, IP_A, IP_B, port, 9999, 100), 30).is_ok());
            used.insert(holding(&ws).unwrap());
        }
        assert_eq!(used.len(), 4);
    }

    #[test]
    fn large_tcp_no_workers_and_worker_removal() {
        let ws = workers(3);
        let mut p = FlowPinner::default();
        assert!(p.send(&ws, ipv4_packet(17, IP_A, IP_B, 1, 443, PINNED_UDP_MAX + 1), 1).is_err());
        assert!(p.send(&ws, ipv4_packet(6, IP_A, IP_B, 1, 443, 100), 1).is_err());
        assert!(p.send(&[], ipv4_packet(17, IP_A, IP_B, 1, 53, 60), 1).is_err());
        let pkt = ipv4_packet(17, IP_A, IP_B, 1234, 53, 80);
        assert!(p.send(&ws, pkt.clone(), 2).is_ok());
        let gone = holding(&ws).unwrap();
        drain(&ws);
        let rest: Vec<_> = ws.iter().filter(|w| w.id != gone).cloned().collect();
        assert!(p.send(&rest, pkt.clone(), 3).is_ok());
        assert!(holding(&rest).is_some());
        assert_eq!(ws[gone].queued(), 0);
    }

    #[test]
    fn overloaded_worker_moves_and_idle_flows_expire() {
        let ws = workers(2);
        let mut p = FlowPinner::default();
        let pkt = ipv4_packet(17, IP_A, IP_B, 1, 53, 80);
        assert!(p.send(&ws, pkt.clone(), 0).is_ok());
        let pinned = holding(&ws).unwrap();
        for _ in ws[pinned].prio_rx.len()..ws[pinned].prio_ch.capacity().unwrap() {
            ws[pinned].prio_ch.try_send(pkt.clone()).unwrap();
        }
        for _ in ws[pinned].send_rx.len()..ws[pinned].send_ch.capacity().unwrap() {
            ws[pinned].send_ch.try_send(pkt.clone()).unwrap();
        }
        assert!(p.send(&ws, pkt.clone(), 2).is_ok());
        assert_eq!(ws[1 - pinned].prio_rx.len(), 1);

        assert!(p.send(&ws, ipv4_packet(17, IP_A, IP_B, 2, 53, 80), PINNED_FLOW_IDLE_MS + PINNED_SWEEP_EVERY_MS + 1).is_ok());
        assert_eq!(p.flow_count(), 1);
    }
}
