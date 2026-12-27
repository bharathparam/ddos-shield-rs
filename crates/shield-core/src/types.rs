use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PolicyMode {
    #[default]
    Monitor,
    Adaptive,
    Strict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ThreatType {
    Normal,
    SynFlood,
    UdpFlood,
    IcmpFlood,
    HttpFlood,
    SlowHttp,
    ConnectionExhaustion,
    PortScan,
    ApiAbuse,
    BruteForce,
    BotBehavior,
    TrafficSpike,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Action {
    Allow,
    RateLimit,
    BlockIp,
    Challenge,
    Drop,
}

/// Lightweight traffic event ingested by the Rust engine (from HTTP middleware, proxy, or sniffer).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrafficEvent {
    pub source_ip: String,
    pub dest_port: u16,
    pub protocol: String,
    pub bytes: u64,
    pub packets: u64,
    pub path: Option<String>,
    pub method: Option<String>,
    pub status_code: Option<u16>,
    pub timestamp_ms: u64,
}

impl TrafficEvent {
    pub fn new(source_ip: impl Into<String>, bytes: u64, packets: u64, timestamp_ms: u64) -> Self {
        Self {
            source_ip: source_ip.into(),
            dest_port: 80,
            protocol: "HTTP".to_string(),
            bytes,
            packets,
            path: None,
            method: None,
            status_code: None,
            timestamp_ms,
        }
    }
}

/// Structured detection event emitted when a threat is identified.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatEvent {
    pub threat_type: ThreatType,
    pub timestamp_ms: u64,
    pub severity: Severity,
    pub confidence: f64,
    pub reason: String,
    pub source_ip: String,
    pub metrics: HashMap<String, f64>,
    pub recommended_action: Action,
    pub applied_action: Action,
}

/// Snapshot of engine runtime metrics.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EngineStats {
    pub events_received: u64,
    pub events_processed: u64,
    pub events_dropped: u64,
    pub threats_detected: u64,
    pub actions_blocked: u64,
    pub actions_rate_limited: u64,
    pub queue_depth: usize,
    pub queue_capacity: usize,
    pub uptime_secs: u64,
}

/// Engine health status.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthStatus {
    pub healthy: bool,
    pub running: bool,
    pub mode: PolicyMode,
    pub message: String,
}
