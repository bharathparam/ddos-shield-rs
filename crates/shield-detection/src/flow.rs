use dashmap::DashMap;
use parking_lot::Mutex;
use shield_core::TrafficEvent;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Debug, Clone)]
struct FlowState {
    packets: u64,
    bytes: u64,
    syn_count: u64,
    udp_count: u64,
    icmp_count: u64,
    rst_count: u64,
    first_seen_ms: u64,
    last_seen_ms: u64,
    dest_ports: HashMap<u16, u64>,
}

/// Snapshot of a source IP's sliding-window flow metrics.
#[derive(Debug, Clone)]
pub struct FlowSnapshot {
    pub source_ip: String,
    pub packets: u64,
    pub bytes: u64,
    pub syn_count: u64,
    pub udp_count: u64,
    pub icmp_count: u64,
    pub rst_count: u64,
    pub duration_secs: f64,
    pub packets_per_sec: f64,
    pub bytes_per_packet: f64,
    pub unique_dest_ports: usize,
    pub dest_port_entropy: f64,
    pub timestamp_ms: u64,
}

/// Sharded, bounded concurrent flow tracker.
pub struct FlowTracker {
    flows: DashMap<String, FlowState>,
    max_flows: usize,
    window_ms: u64,
    evictions: AtomicUsize,
    admit_lock: Mutex<()>,
}

impl FlowTracker {
    pub fn new(max_flows: usize, window_ms: u64) -> Self {
        Self {
            flows: DashMap::with_capacity(max_flows.min(16_384)),
            max_flows: max_flows.max(1),
            window_ms: window_ms.max(100),
            evictions: AtomicUsize::new(0),
            admit_lock: Mutex::new(()),
        }
    }

    /// Record a traffic event and return a snapshot of the updated flow.
    pub fn record(&self, event: &TrafficEvent) -> FlowSnapshot {
        let now_ms = event.timestamp_ms;

        // Existing flows hold their shard guard until the update is complete.
        // Only the admission path may insert, including when a flow was evicted
        // between requests.
        let mut entry = match self.flows.get_mut(&event.source_ip) {
            Some(entry) => entry,
            None => {
                let _guard = self.admit_lock.lock();
                let at_capacity = self.flows.len() >= self.max_flows;
                if at_capacity && !self.flows.contains_key(&event.source_ip) {
                    let key_to_evict = self.flows.iter().next().map(|entry| entry.key().clone());
                    if let Some(key) = key_to_evict {
                        self.flows.remove(&key);
                        self.evictions.fetch_add(1, Ordering::Relaxed);
                    }
                }
                self.flows
                    .entry(event.source_ip.clone())
                    .or_insert_with(|| FlowState {
                        packets: 0,
                        bytes: 0,
                        syn_count: 0,
                        udp_count: 0,
                        icmp_count: 0,
                        rst_count: 0,
                        first_seen_ms: now_ms,
                        last_seen_ms: now_ms,
                        dest_ports: HashMap::with_capacity(4),
                    })
            }
        };

        // Reset sliding window if expired
        if now_ms.saturating_sub(entry.first_seen_ms) > self.window_ms {
            entry.packets = 0;
            entry.bytes = 0;
            entry.syn_count = 0;
            entry.udp_count = 0;
            entry.icmp_count = 0;
            entry.rst_count = 0;
            entry.first_seen_ms = now_ms;
            entry.dest_ports.clear();
        }

        entry.packets = entry.packets.saturating_add(event.packets.max(1));
        entry.bytes = entry.bytes.saturating_add(event.bytes);
        entry.last_seen_ms = now_ms;

        let proto = event.protocol.to_ascii_uppercase();
        if proto == "SYN" || proto == "TCP_SYN" {
            entry.syn_count = entry.syn_count.saturating_add(event.packets.max(1));
        } else if proto == "UDP" {
            entry.udp_count = entry.udp_count.saturating_add(event.packets.max(1));
        } else if proto == "ICMP" {
            entry.icmp_count = entry.icmp_count.saturating_add(event.packets.max(1));
        } else if proto == "RST" || proto == "TCP_RST" {
            entry.rst_count = entry.rst_count.saturating_add(event.packets.max(1));
        }

        if entry.dest_ports.len() < 256 {
            *entry.dest_ports.entry(event.dest_port).or_insert(0) += 1;
        }

        let elapsed_ms = entry
            .last_seen_ms
            .saturating_sub(entry.first_seen_ms)
            .max(1);
        let duration_secs = (elapsed_ms as f64) / 1000.0;
        let pps = (entry.packets as f64) / duration_secs.max(0.001);
        let bpp = if entry.packets > 0 {
            (entry.bytes as f64) / (entry.packets as f64)
        } else {
            0.0
        };

        let port_entropy = shannon_entropy(&entry.dest_ports);

        FlowSnapshot {
            source_ip: event.source_ip.clone(),
            packets: entry.packets,
            bytes: entry.bytes,
            syn_count: entry.syn_count,
            udp_count: entry.udp_count,
            icmp_count: entry.icmp_count,
            rst_count: entry.rst_count,
            duration_secs,
            packets_per_sec: pps,
            bytes_per_packet: bpp,
            unique_dest_ports: entry.dest_ports.len(),
            dest_port_entropy: port_entropy,
            timestamp_ms: now_ms,
        }
    }

    pub fn active_flows(&self) -> usize {
        // DashMap counts shards separately; prevent concurrent admissions and
        // evictions from being observed as an inconsistent total.
        let _guard = self.admit_lock.lock();
        self.flows.len()
    }

    pub fn evictions(&self) -> usize {
        self.evictions.load(Ordering::Relaxed)
    }
}

fn shannon_entropy(counts: &HashMap<u16, u64>) -> f64 {
    let total: u64 = counts.values().sum();
    if total == 0 {
        return 0.0;
    }
    let total_f = total as f64;
    let mut entropy = 0.0;
    for &c in counts.values() {
        if c > 0 {
            let p = (c as f64) / total_f;
            entropy -= p * p.log2();
        }
    }
    entropy
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_flow_tracker_bounded_and_window() {
        let tracker = FlowTracker::new(2, 5000);
        let ev1 = TrafficEvent::new("10.0.0.1", 500, 10, 1000);
        let ev2 = TrafficEvent::new("10.0.0.2", 500, 10, 1000);
        let ev3 = TrafficEvent::new("10.0.0.3", 500, 10, 1000);

        tracker.record(&ev1);
        tracker.record(&ev2);
        let snap3 = tracker.record(&ev3);

        assert!(tracker.active_flows() <= 2);
        assert_eq!(snap3.packets, 10);
    }

    #[test]
    fn test_flow_tracker_strict_concurrent_capacity() {
        use std::sync::{Arc, Barrier};
        use std::thread;

        let tracker = Arc::new(FlowTracker::new(50, 5000));
        let barrier = Arc::new(Barrier::new(8));
        let max_obs = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();

        for t in 0..8 {
            let tr = Arc::clone(&tracker);
            let br = Arc::clone(&barrier);
            let mo = Arc::clone(&max_obs);
            handles.push(thread::spawn(move || {
                br.wait();
                for i in 0..200 {
                    let ev = TrafficEvent::new(format!("10.{}.{}.1", t, i), 64, 1, 1000);
                    tr.record(&ev);
                    let len = tr.active_flows();
                    mo.fetch_max(len, Ordering::Relaxed);
                    assert!(len <= 50, "Capacity exceeded: {}", len);
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert!(max_obs.load(Ordering::Relaxed) <= 50);
        assert!(tracker.active_flows() <= 50);
        assert!(tracker.evictions() > 0);
    }
}
