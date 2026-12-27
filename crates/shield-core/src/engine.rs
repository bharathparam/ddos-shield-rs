use crate::config::ShieldConfig;
use crate::types::{Action, EngineStats, HealthStatus, TrafficEvent};
use crossbeam_channel::{bounded, Receiver, Sender, TrySendError};
use parking_lot::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

struct EngineMetrics {
    events_received: AtomicU64,
    events_processed: AtomicU64,
    events_dropped: AtomicU64,
    threats_detected: AtomicU64,
    actions_blocked: AtomicU64,
    actions_rate_limited: AtomicU64,
}

impl Default for EngineMetrics {
    fn default() -> Self {
        Self {
            events_received: AtomicU64::new(0),
            events_processed: AtomicU64::new(0),
            events_dropped: AtomicU64::new(0),
            threats_detected: AtomicU64::new(0),
            actions_blocked: AtomicU64::new(0),
            actions_rate_limited: AtomicU64::new(0),
        }
    }
}

/// Bounded, multi-worker Rust security engine.
pub struct ShieldEngine {
    config: ShieldConfig,
    running: Arc<AtomicBool>,
    metrics: Arc<EngineMetrics>,
    tx: Mutex<Option<Sender<TrafficEvent>>>,
    workers: Mutex<Vec<JoinHandle<()>>>,
    started_at: Mutex<Option<Instant>>,
}

impl ShieldEngine {
    pub fn new(config: ShieldConfig) -> Self {
        Self {
            config,
            running: Arc::new(AtomicBool::new(false)),
            metrics: Arc::new(EngineMetrics::default()),
            tx: Mutex::new(None),
            workers: Mutex::new(Vec::new()),
            started_at: Mutex::new(None),
        }
    }

    pub fn config(&self) -> &ShieldConfig {
        &self.config
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }

    /// Start the bounded worker pool. Idempotent if already running.
    pub fn start(&self) {
        if self.running.swap(true, Ordering::AcqRel) {
            return;
        }

        let (tx, rx): (Sender<TrafficEvent>, Receiver<TrafficEvent>) =
            bounded(self.config.engine.queue_capacity);

        *self.tx.lock() = Some(tx);
        *self.started_at.lock() = Some(Instant::now());

        let mut handles = self.workers.lock();
        for idx in 0..self.config.engine.workers {
            let rx_clone = rx.clone();
            let running_clone = Arc::clone(&self.running);
            let metrics_clone = Arc::clone(&self.metrics);

            let handle = thread::Builder::new()
                .name(format!("shield-worker-{}", idx))
                .spawn(move || {
                    while running_clone.load(Ordering::Acquire) {
                        match rx_clone.recv_timeout(Duration::from_millis(50)) {
                            Ok(_event) => {
                                metrics_clone
                                    .events_processed
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                            Err(crossbeam_channel::RecvTimeoutError::Timeout) => continue,
                            Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
                        }
                    }
                    // Drain remaining queued events on graceful shutdown
                    while let Ok(_event) = rx_clone.try_recv() {
                        metrics_clone
                            .events_processed
                            .fetch_add(1, Ordering::Relaxed);
                    }
                })
                .expect("failed to spawn shield worker thread");
            handles.push(handle);
        }
    }

    /// Gracefully stop the engine and join worker threads.
    pub fn stop(&self) {
        if !self.running.swap(false, Ordering::AcqRel) {
            return;
        }
        // Drop sender so workers exit after draining
        *self.tx.lock() = None;
        let mut handles = self.workers.lock();
        for handle in handles.drain(..) {
            let _ = handle.join();
        }
    }

    /// Non-blocking synchronous ingestion with backpressure.
    /// Returns `Action::Allow` immediately; drops telemetry if queue is full.
    pub fn ingest(&self, event: TrafficEvent) -> Action {
        self.metrics.events_received.fetch_add(1, Ordering::Relaxed);
        if !self.is_running() {
            return Action::Allow;
        }

        let guard = self.tx.lock();
        if let Some(tx) = guard.as_ref() {
            match tx.try_send(event) {
                Ok(()) => {}
                Err(TrySendError::Full(_)) => {
                    self.metrics.events_dropped.fetch_add(1, Ordering::Relaxed);
                }
                Err(TrySendError::Disconnected(_)) => {
                    self.metrics.events_dropped.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        Action::Allow
    }

    /// Record one final policy decision, separately from queue delivery.
    /// Threats count emitted threat records, not unique attackers.
    pub fn record_policy_decision(&self, action: Action, threat_detected: bool) {
        if threat_detected {
            self.metrics
                .threats_detected
                .fetch_add(1, Ordering::Relaxed);
        }
        match action {
            Action::BlockIp | Action::Drop => {
                self.metrics.actions_blocked.fetch_add(1, Ordering::Relaxed);
            }
            Action::RateLimit | Action::Challenge => {
                self.metrics
                    .actions_rate_limited
                    .fetch_add(1, Ordering::Relaxed);
            }
            Action::Allow => {}
        }
    }

    pub fn stats(&self) -> EngineStats {
        let queue_depth = self.tx.lock().as_ref().map(|tx| tx.len()).unwrap_or(0);
        let uptime_secs = self
            .started_at
            .lock()
            .map(|t| t.elapsed().as_secs())
            .unwrap_or(0);

        EngineStats {
            events_received: self.metrics.events_received.load(Ordering::Relaxed),
            events_processed: self.metrics.events_processed.load(Ordering::Relaxed),
            events_dropped: self.metrics.events_dropped.load(Ordering::Relaxed),
            threats_detected: self.metrics.threats_detected.load(Ordering::Relaxed),
            actions_blocked: self.metrics.actions_blocked.load(Ordering::Relaxed),
            actions_rate_limited: self.metrics.actions_rate_limited.load(Ordering::Relaxed),
            queue_depth,
            queue_capacity: self.config.engine.queue_capacity,
            uptime_secs,
        }
    }

    pub fn health(&self) -> HealthStatus {
        let running = self.is_running();
        HealthStatus {
            healthy: true,
            running,
            mode: self.config.engine.mode,
            message: if running {
                "ShieldEngine is running".to_string()
            } else {
                "ShieldEngine is stopped".to_string()
            },
        }
    }
}

impl Drop for ShieldEngine {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_final_policy_metrics() {
        let engine = ShieldEngine::new(ShieldConfig::default());
        engine.record_policy_decision(Action::Allow, true);
        engine.record_policy_decision(Action::RateLimit, true);
        engine.record_policy_decision(Action::BlockIp, false);
        engine.record_policy_decision(Action::Allow, false);
        let stats = engine.stats();
        assert_eq!(stats.threats_detected, 2);
        assert_eq!(stats.actions_rate_limited, 1);
        assert_eq!(stats.actions_blocked, 1);
    }

    #[test]
    fn test_engine_lifecycle_and_bounded_ingest() {
        let mut cfg = ShieldConfig::default();
        cfg.engine.workers = 2;
        cfg.engine.queue_capacity = 64;

        let engine = ShieldEngine::new(cfg);
        assert!(!engine.is_running());

        engine.start();
        assert!(engine.is_running());

        for i in 0..50 {
            let ev = TrafficEvent::new("192.168.1.10", 128, 1, 1_700_000_000_000 + i);
            assert_eq!(engine.ingest(ev), Action::Allow);
        }

        engine.stop();
        assert!(!engine.is_running());

        let stats = engine.stats();
        assert_eq!(stats.events_received, 50);
        assert_eq!(stats.events_processed + stats.events_dropped, 50);
    }
}
