#![allow(clippy::useless_conversion)]

use crossbeam_channel::{bounded, Sender, TrySendError};
use dashmap::DashMap;
use parking_lot::Mutex;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList};
use shield_core::{
    Action, EngineStats, HealthStatus, PolicyMode, Severity, ShieldConfig, ShieldEngine,
    ThreatEvent, ThreatType, TrafficEvent,
};
use shield_dashboard::{DashboardServer, TelemetryProvider};
use shield_detection::{
    extract_features, extract_http_features, FlowTracker, HybridDetector, RuleThresholds,
};
use shield_inference::{EnsembleModel, FeatureSchema, ModelManager};
use shield_mitigation::MitigationEngine;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

#[pyclass(name = "ShieldConfig")]
#[derive(Clone)]
pub struct PyShieldConfig {
    pub inner: ShieldConfig,
}

#[pymethods]
#[allow(clippy::useless_conversion)]
impl PyShieldConfig {
    #[new]
    #[pyo3(signature = (mode="monitor", workers=4, max_flows=100_000, rules_enabled=true, ml_enabled=true, dashboard_enabled=true, dashboard_port=9090))]
    fn new(
        mode: &str,
        workers: usize,
        max_flows: usize,
        rules_enabled: bool,
        ml_enabled: bool,
        dashboard_enabled: bool,
        dashboard_port: u16,
    ) -> PyResult<Self> {
        let policy_mode = match mode.to_lowercase().as_str() {
            "monitor" => PolicyMode::Monitor,
            "adaptive" => PolicyMode::Adaptive,
            "strict" => PolicyMode::Strict,
            other => {
                return Err(PyValueError::new_err(format!(
                    "Invalid mode '{}': expected 'monitor', 'adaptive', or 'strict'",
                    other
                )))
            }
        };

        let mut cfg = ShieldConfig::default();
        cfg.engine.mode = policy_mode;
        cfg.engine.workers = workers;
        cfg.engine.max_flows = max_flows;
        cfg.detection.rules_enabled = rules_enabled;
        cfg.detection.ml_enabled = ml_enabled;
        cfg.dashboard.enabled = dashboard_enabled;
        cfg.dashboard.port = dashboard_port;
        cfg.validate()
            .map_err(|e| PyValueError::new_err(e.to_string()))?;

        Ok(Self { inner: cfg })
    }

    #[staticmethod]
    fn from_toml(path: &str) -> PyResult<Self> {
        let cfg =
            ShieldConfig::from_file(path).map_err(|e| PyValueError::new_err(e.to_string()))?;
        Ok(Self { inner: cfg })
    }

    #[getter]
    fn mode(&self) -> &'static str {
        match self.inner.engine.mode {
            PolicyMode::Monitor => "monitor",
            PolicyMode::Adaptive => "adaptive",
            PolicyMode::Strict => "strict",
        }
    }

    #[getter]
    fn ml_enabled(&self) -> bool {
        self.inner.detection.ml_enabled
    }

    #[getter]
    fn dashboard_enabled(&self) -> bool {
        self.inner.dashboard.enabled
    }

    #[getter]
    fn dashboard_port(&self) -> u16 {
        self.inner.dashboard.port
    }
}

struct InferenceStats {
    runs: AtomicU64,
    dropped: AtomicU64,
    total_ns: AtomicU64,
}

impl Default for InferenceStats {
    fn default() -> Self {
        Self {
            runs: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            total_ns: AtomicU64::new(0),
        }
    }
}

type CacheKey = (String, u8);
type CachedPred = (bool, f64, u64, u64);
type InfJob = (String, Vec<f32>, u64, u64, u8, Arc<EnsembleModel>);

#[pyclass(name = "ShieldEngine")]
pub struct PyShieldEngine {
    inner: Arc<ShieldEngine>,
    flows: Arc<FlowTracker>,
    detector: Arc<HybridDetector>,
    model_mgr: Arc<ModelManager>,
    http_model_mgr: Arc<ModelManager>,
    mitigation: Arc<MitigationEngine>,
    threats: Arc<Mutex<VecDeque<ThreatEvent>>>,
    dashboard: Mutex<Option<DashboardServer>>,
    last_eval_ms: Arc<DashMap<CacheKey, u64>>,
    ml_cache: Arc<DashMap<CacheKey, CachedPred>>,
    inf_tx: Mutex<Option<Sender<InfJob>>>,
    inf_worker: Mutex<Option<JoinHandle<()>>>,
    inf_running: Arc<AtomicBool>,
    inf_stats: Arc<InferenceStats>,
    mono_start: Instant,
}

struct EngineTelemetry {
    inner: Arc<ShieldEngine>,
    flows: Arc<FlowTracker>,
    threats: Arc<Mutex<VecDeque<ThreatEvent>>>,
}

impl TelemetryProvider for EngineTelemetry {
    fn stats(&self) -> EngineStats {
        self.inner.stats()
    }
    fn active_flows(&self) -> usize {
        self.flows.active_flows()
    }
    fn health(&self) -> HealthStatus {
        self.inner.health()
    }
    fn recent_threats(&self, limit: usize) -> Vec<ThreatEvent> {
        self.threats
            .lock()
            .iter()
            .rev()
            .take(limit)
            .cloned()
            .collect()
    }
}

fn action_to_str(action: Action) -> &'static str {
    match action {
        Action::Allow => "ALLOW",
        Action::RateLimit => "RATE_LIMIT",
        Action::BlockIp => "BLOCK_IP",
        Action::Challenge => "CHALLENGE",
        Action::Drop => "DROP",
    }
}

#[pymethods]
#[allow(clippy::useless_conversion)]
impl PyShieldEngine {
    #[new]
    fn new(config: &PyShieldConfig) -> Self {
        let max_flows = config.inner.engine.max_flows;
        Self {
            inner: Arc::new(ShieldEngine::new(config.inner.clone())),
            flows: Arc::new(FlowTracker::new(max_flows, 5_000)),
            detector: Arc::new(HybridDetector::new(RuleThresholds::default())),
            model_mgr: Arc::new(ModelManager::new()),
            http_model_mgr: Arc::new(ModelManager::new()),
            mitigation: Arc::new(MitigationEngine::default()),
            threats: Arc::new(Mutex::new(VecDeque::with_capacity(1000))),
            dashboard: Mutex::new(None),
            last_eval_ms: Arc::new(DashMap::new()),
            ml_cache: Arc::new(DashMap::new()),
            inf_tx: Mutex::new(None),
            inf_worker: Mutex::new(None),
            inf_running: Arc::new(AtomicBool::new(false)),
            inf_stats: Arc::new(InferenceStats::default()),
            mono_start: Instant::now(),
        }
    }

    #[pyo3(signature = (host="127.0.0.1", port=9090, auth_token=None))]
    fn start_dashboard(
        &self,
        py: Python<'_>,
        host: &str,
        port: u16,
        auth_token: Option<String>,
    ) -> PyResult<u16> {
        let mut guard = self.dashboard.lock();
        if let Some(srv) = guard.as_ref() {
            return Ok(srv.addr().port());
        }
        let provider = Arc::new(EngineTelemetry {
            inner: Arc::clone(&self.inner),
            flows: Arc::clone(&self.flows),
            threats: Arc::clone(&self.threats),
        });
        let srv = py
            .allow_threads(|| DashboardServer::start(host, port, provider, auth_token))
            .map_err(PyValueError::new_err)?;
        let bound_port = srv.addr().port();
        *guard = Some(srv);
        Ok(bound_port)
    }

    fn stop_dashboard(&self, py: Python<'_>) {
        if let Some(srv) = self.dashboard.lock().take() {
            py.allow_threads(|| srv.stop());
        }
    }

    fn start(&self, py: Python<'_>) {
        py.allow_threads(|| {
            self.inner.start();
            if !self.inf_running.swap(true, Ordering::AcqRel) {
                let (tx, rx) =
                    bounded::<(String, Vec<f32>, u64, u64, u8, Arc<EnsembleModel>)>(1024);
                *self.inf_tx.lock() = Some(tx);
                let running = Arc::clone(&self.inf_running);
                let cache = Arc::clone(&self.ml_cache);
                let stats = Arc::clone(&self.inf_stats);
                let threats = Arc::clone(&self.threats);
                let mode = self.inner.config().engine.mode;

                let handle = std::thread::Builder::new()
                    .name("shield-ml-worker".into())
                    .spawn(move || {
                        while running.load(Ordering::Acquire) {
                            match rx.recv_timeout(Duration::from_millis(50)) {
                                Ok((ip, feats, ts, gen_id, schema_id, model_snap)) => {
                                    let t0 = Instant::now();
                                    if let Ok(res) = model_snap.predict(&feats) {
                                        let ns = t0.elapsed().as_nanos() as u64;
                                        stats.runs.fetch_add(1, Ordering::Relaxed);
                                        stats.total_ns.fetch_add(ns, Ordering::Relaxed);
                                        cache.insert(
                                            (ip.clone(), schema_id),
                                            (res.is_attack, res.confidence, ts, gen_id),
                                        );
                                        if res.is_attack && res.confidence >= 0.85 {
                                            let rec_action = if res.confidence >= 0.90 {
                                                Action::BlockIp
                                            } else {
                                                Action::RateLimit
                                            };
                                            let app_action = match mode {
                                                PolicyMode::Monitor => Action::Allow,
                                                PolicyMode::Adaptive | PolicyMode::Strict => {
                                                    rec_action
                                                }
                                            };
                                            let mut m = HashMap::new();
                                            m.insert("ml_confidence".to_string(), res.confidence);
                                            m.insert("rf_prob".to_string(), res.rf_prob);
                                            m.insert("xgb_prob".to_string(), res.xgb_prob);
                                            let ev = ThreatEvent {
                                                threat_type: ThreatType::TrafficSpike,
                                                timestamp_ms: ts,
                                                severity: Severity::High,
                                                confidence: res.confidence,
                                                reason: format!(
                                                    "ML ensemble detected attack (conf={:.3})",
                                                    res.confidence
                                                ),
                                                source_ip: ip,
                                                metrics: m,
                                                recommended_action: rec_action,
                                                applied_action: app_action,
                                            };
                                            let mut g = threats.lock();
                                            if g.len() >= 1000 {
                                                g.pop_front();
                                            }
                                            g.push_back(ev);
                                        }
                                    }
                                }
                                Err(crossbeam_channel::RecvTimeoutError::Timeout) => continue,
                                Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
                            }
                        }
                    })
                    .expect("failed to spawn ML worker");
                *self.inf_worker.lock() = Some(handle);
            }
        });
    }

    fn stop(&self, py: Python<'_>) {
        py.allow_threads(|| {
            if self.inf_running.swap(false, Ordering::AcqRel) {
                *self.inf_tx.lock() = None;
                if let Some(h) = self.inf_worker.lock().take() {
                    let _ = h.join();
                }
            }
            self.inner.stop();
        });
    }

    fn is_running(&self) -> bool {
        self.inner.is_running()
    }

    fn allowlist_add(&self, ip: String) {
        self.mitigation.allowlist_add(ip);
    }

    fn denylist_add(&self, ip: String) {
        self.mitigation.denylist_add(ip);
    }

    fn unblock_ip(&self, ip: &str, now_ms: u64) -> bool {
        self.mitigation.unblock_ip(ip, now_ms)
    }

    fn active_blocks(&self, now_ms: u64) -> Vec<String> {
        self.mitigation.active_blocks(now_ms)
    }

    fn active_flows(&self) -> usize {
        self.flows.active_flows()
    }

    fn load_model(&self, py: Python<'_>, path: &str) -> PyResult<String> {
        py.allow_threads(|| {
            let preview = shield_inference::EnsembleModel::from_file(path)
                .map_err(|e| PyValueError::new_err(e.to_string()))?;
            let mgr = match preview.resolved_schema() {
                Some(FeatureSchema::Http6) => &self.http_model_mgr,
                Some(FeatureSchema::Network15) => &self.model_mgr,
                None => return Err(PyValueError::new_err("Unsupported model feature schema")),
            };
            mgr.load_file(path)
                .map(|(ver, _)| ver)
                .map_err(|e| PyValueError::new_err(e.to_string()))
        })
    }

    fn predict_features<'py>(
        &self,
        py: Python<'py>,
        features: Vec<f32>,
    ) -> PyResult<Bound<'py, PyDict>> {
        let res = py
            .allow_threads(|| self.model_mgr.predict(&features))
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        let d = PyDict::new_bound(py);
        d.set_item("is_attack", res.is_attack)?;
        d.set_item("confidence", res.confidence)?;
        d.set_item("rf_prob", res.rf_prob)?;
        d.set_item("xgb_prob", res.xgb_prob)?;
        Ok(d)
    }

    #[pyo3(signature = (source_ip, bytes=0, packets=1, dest_port=80, protocol="HTTP", path=None, method=None, status_code=None, timestamp_ms=0))]
    #[allow(clippy::too_many_arguments)]
    fn process_event(
        &self,
        py: Python<'_>,
        source_ip: String,
        bytes: u64,
        packets: u64,
        dest_port: u16,
        protocol: &str,
        path: Option<String>,
        method: Option<String>,
        status_code: Option<u16>,
        timestamp_ms: u64,
    ) -> &'static str {
        let event = TrafficEvent {
            source_ip,
            dest_port,
            protocol: protocol.to_string(),
            bytes,
            packets,
            path,
            method,
            status_code,
            timestamp_ms,
        };
        let action = py.allow_threads(|| {
            let mode = self.inner.config().engine.mode;
            let mono_ms = self.mono_start.elapsed().as_millis() as u64;
            if self.mitigation.is_allowlisted(&event.source_ip) {
                self.inner.ingest(event);
                self.inner.record_policy_decision(Action::Allow, false);
                return Action::Allow;
            }
            let is_http = event.protocol.eq_ignore_ascii_case("HTTP");
            let pre_action = self.mitigation.evaluate(&event.source_ip, mono_ms, mode);
            if pre_action != Action::Allow {
                self.inner.ingest(event);
                self.inner.record_policy_decision(pre_action, false);
                return pre_action;
            }
            let snap = self.flows.record(&event);
            let src = event.source_ip.clone();
            let mut action = self.inner.ingest(event);

            // Schema-aware ML routing: HTTP -> Http6 (0), Network -> Network15 (1)
            if self.inner.config().detection.ml_enabled {
                let (target_mgr, expected_schema, schema_id, feats_vec) = if is_http {
                    (
                        &self.http_model_mgr,
                        FeatureSchema::Http6,
                        0u8,
                        extract_http_features(&snap).to_vec(),
                    )
                } else {
                    (
                        &self.model_mgr,
                        FeatureSchema::Network15,
                        1u8,
                        extract_features(&snap).to_vec(),
                    )
                };
                if let Some((model, gen_id)) = target_mgr.snapshot() {
                    if model.resolved_schema() == Some(expected_schema) {
                        let cache_key = (src.clone(), schema_id);
                        let should_eval = match self.last_eval_ms.get(&cache_key) {
                            Some(prev) => mono_ms.saturating_sub(*prev) >= 1000,
                            None => true,
                        };
                        if should_eval {
                            if self.last_eval_ms.len() >= self.inner.config().engine.max_flows {
                                let evict =
                                    self.last_eval_ms.iter().next().map(|e| e.key().clone());
                                if let Some(k) = evict {
                                    self.last_eval_ms.remove(&k);
                                    self.ml_cache.remove(&k);
                                }
                            }
                            self.last_eval_ms.insert(cache_key.clone(), mono_ms);
                            if let Some(tx) = self.inf_tx.lock().as_ref() {
                                if let Err(TrySendError::Full(_)) = tx.try_send((
                                    src.clone(),
                                    feats_vec,
                                    mono_ms,
                                    gen_id,
                                    schema_id,
                                    Arc::clone(&model),
                                )) {
                                    self.inf_stats.dropped.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                        if let Some(entry) = self.ml_cache.get(&cache_key) {
                            let (is_att, conf, cached_ts, cached_gen) = *entry;
                            if cached_gen == gen_id
                                && mono_ms.saturating_sub(cached_ts) <= 10_000
                                && is_att
                                && conf >= 0.85
                                && mode != PolicyMode::Monitor
                            {
                                action = if conf >= 0.90 {
                                    Action::BlockIp
                                } else {
                                    Action::RateLimit
                                };
                            }
                        }
                    }
                }
            }
            let mut threat_detected = false;
            if self.inner.config().detection.rules_enabled {
                if let Some(threat) = self.detector.evaluate(&snap, mode) {
                    action = threat.applied_action;
                    if action == Action::BlockIp {
                        self.mitigation.block_ip(
                            &threat.source_ip,
                            60_000,
                            threat.timestamp_ms,
                            &threat.reason,
                        );
                    }
                    let mut guard = self.threats.lock();
                    if guard.len() >= 1000 {
                        guard.pop_front();
                    }
                    guard.push_back(threat);
                    threat_detected = true;
                }
            }
            self.inner.record_policy_decision(action, threat_detected);
            action
        });
        action_to_str(action)
    }

    #[pyo3(signature = (limit=50))]
    fn recent_threats<'py>(&self, py: Python<'py>, limit: usize) -> PyResult<Bound<'py, PyList>> {
        let items: Vec<ThreatEvent> = {
            let guard = self.threats.lock();
            guard.iter().rev().take(limit).cloned().collect()
        };
        let list = PyList::empty_bound(py);
        for t in items {
            let d = PyDict::new_bound(py);
            d.set_item("threat_type", format!("{:?}", t.threat_type))?;
            d.set_item("timestamp_ms", t.timestamp_ms)?;
            d.set_item("severity", format!("{:?}", t.severity))?;
            d.set_item("confidence", t.confidence)?;
            d.set_item("reason", t.reason)?;
            d.set_item("source_ip", t.source_ip)?;
            d.set_item("recommended_action", action_to_str(t.recommended_action))?;
            d.set_item("applied_action", action_to_str(t.applied_action))?;
            list.append(d)?;
        }
        Ok(list)
    }

    fn inference_stats<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let runs = self.inf_stats.runs.load(Ordering::Relaxed);
        let dropped = self.inf_stats.dropped.load(Ordering::Relaxed);
        let total_ns = self.inf_stats.total_ns.load(Ordering::Relaxed);
        let avg_us = if runs > 0 {
            (total_ns as f64 / runs as f64) / 1000.0
        } else {
            0.0
        };
        let d = PyDict::new_bound(py);
        d.set_item("inference_runs", runs)?;
        d.set_item("inference_dropped", dropped)?;
        d.set_item("inference_avg_us", avg_us)?;
        d.set_item("model_version", self.model_mgr.model_version())?;
        Ok(d)
    }

    fn stats<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let s = py.allow_threads(|| self.inner.stats());
        let dict = PyDict::new_bound(py);
        dict.set_item("events_received", s.events_received)?;
        dict.set_item("events_processed", s.events_processed)?;
        dict.set_item("events_dropped", s.events_dropped)?;
        dict.set_item("threats_detected", s.threats_detected)?;
        dict.set_item("actions_blocked", s.actions_blocked)?;
        dict.set_item("actions_rate_limited", s.actions_rate_limited)?;
        dict.set_item("queue_depth", s.queue_depth)?;
        dict.set_item("queue_capacity", s.queue_capacity)?;
        dict.set_item("uptime_secs", s.uptime_secs)?;
        Ok(dict)
    }

    fn health<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let h = py.allow_threads(|| self.inner.health());
        let dict = PyDict::new_bound(py);
        dict.set_item("healthy", h.healthy)?;
        dict.set_item("running", h.running)?;
        dict.set_item("message", h.message)?;
        Ok(dict)
    }
}

#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyShieldConfig>()?;
    m.add_class::<PyShieldEngine>()?;
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    Ok(())
}
