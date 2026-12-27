use crate::flow::FlowSnapshot;
use shield_core::{Action, PolicyMode, Severity, ThreatEvent, ThreatType};
use std::collections::HashMap;

#[derive(Debug, Clone)]
pub struct RuleThresholds {
    pub pps_spike_threshold: f64,
    pub syn_ratio_threshold: f64,
    pub udp_ratio_threshold: f64,
    pub icmp_ratio_threshold: f64,
    pub port_scan_unique_ports: usize,
    pub http_flood_rps: f64,
}

impl Default for RuleThresholds {
    fn default() -> Self {
        Self {
            pps_spike_threshold: 10_000.0,
            syn_ratio_threshold: 0.75,
            udp_ratio_threshold: 0.70,
            icmp_ratio_threshold: 0.70,
            port_scan_unique_ports: 25,
            http_flood_rps: 500.0,
        }
    }
}

/// Hybrid Layer-1 (deterministic rules) + Layer-2 (statistical) detector.
pub struct HybridDetector {
    thresholds: RuleThresholds,
}

impl HybridDetector {
    pub fn new(thresholds: RuleThresholds) -> Self {
        Self { thresholds }
    }

    pub fn evaluate(&self, flow: &FlowSnapshot, mode: PolicyMode) -> Option<ThreatEvent> {
        let pkts = flow.packets.max(1) as f64;
        let syn_ratio = (flow.syn_count as f64) / pkts;
        let udp_ratio = (flow.udp_count as f64) / pkts;
        let icmp_ratio = (flow.icmp_count as f64) / pkts;

        let mut threat: Option<(ThreatType, Severity, f64, String)> = None;

        if flow.packets_per_sec >= self.thresholds.pps_spike_threshold {
            if syn_ratio >= self.thresholds.syn_ratio_threshold {
                threat = Some((
                    ThreatType::SynFlood,
                    Severity::Critical,
                    0.95,
                    format!(
                        "High PPS ({:.0}) with SYN ratio {:.2}",
                        flow.packets_per_sec, syn_ratio
                    ),
                ));
            } else if udp_ratio >= self.thresholds.udp_ratio_threshold {
                threat = Some((
                    ThreatType::UdpFlood,
                    Severity::High,
                    0.90,
                    format!(
                        "High PPS ({:.0}) with UDP ratio {:.2}",
                        flow.packets_per_sec, udp_ratio
                    ),
                ));
            } else if icmp_ratio >= self.thresholds.icmp_ratio_threshold {
                threat = Some((
                    ThreatType::IcmpFlood,
                    Severity::High,
                    0.90,
                    format!(
                        "High PPS ({:.0}) with ICMP ratio {:.2}",
                        flow.packets_per_sec, icmp_ratio
                    ),
                ));
            } else {
                threat = Some((
                    ThreatType::TrafficSpike,
                    Severity::High,
                    0.85,
                    format!("Volumetric traffic spike ({:.0} pps)", flow.packets_per_sec),
                ));
            }
        } else if flow.unique_dest_ports >= self.thresholds.port_scan_unique_ports {
            threat = Some((
                ThreatType::PortScan,
                Severity::Medium,
                0.80,
                format!(
                    "Port scan behavior: {} unique destination ports",
                    flow.unique_dest_ports
                ),
            ));
        } else if flow.packets >= 20
            && flow.packets_per_sec >= self.thresholds.http_flood_rps
            && flow.syn_count == 0
            && flow.udp_count == 0
            && flow.icmp_count == 0
        {
            threat = Some((
                ThreatType::HttpFlood,
                Severity::High,
                0.85,
                format!("HTTP request flood ({:.0} req/s)", flow.packets_per_sec),
            ));
        }

        let (threat_type, severity, confidence, reason) = threat?;

        let recommended_action = if confidence >= 0.90 {
            Action::BlockIp
        } else {
            Action::RateLimit
        };

        let applied_action = match mode {
            PolicyMode::Monitor => Action::Allow,
            PolicyMode::Adaptive | PolicyMode::Strict => recommended_action,
        };

        let mut metrics = HashMap::new();
        metrics.insert("packets_per_sec".to_string(), flow.packets_per_sec);
        metrics.insert("bytes_per_packet".to_string(), flow.bytes_per_packet);
        metrics.insert("syn_ratio".to_string(), syn_ratio);
        metrics.insert(
            "unique_dest_ports".to_string(),
            flow.unique_dest_ports as f64,
        );

        Some(ThreatEvent {
            threat_type,
            timestamp_ms: flow.timestamp_ms,
            severity,
            confidence,
            reason,
            source_ip: flow.source_ip.clone(),
            metrics,
            recommended_action,
            applied_action,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_syn_flood_detection_and_monitor_mode() {
        let detector = HybridDetector::new(RuleThresholds::default());
        let flow = FlowSnapshot {
            source_ip: "203.0.113.5".into(),
            packets: 5000,
            bytes: 320_000,
            syn_count: 4500,
            udp_count: 0,
            icmp_count: 0,
            rst_count: 0,
            duration_secs: 0.2,
            packets_per_sec: 25_000.0,
            bytes_per_packet: 64.0,
            unique_dest_ports: 1,
            dest_port_entropy: 0.0,
            timestamp_ms: 1_700_000_000_000,
        };

        let ev = detector.evaluate(&flow, PolicyMode::Monitor).unwrap();
        assert_eq!(ev.threat_type, ThreatType::SynFlood);
        assert_eq!(ev.recommended_action, Action::BlockIp);
        assert_eq!(ev.applied_action, Action::Allow);
    }

    #[test]
    fn test_first_http_request_not_flagged_as_flood() {
        let detector = HybridDetector::new(RuleThresholds::default());
        let first_req = FlowSnapshot {
            source_ip: "127.0.0.1".into(),
            packets: 1,
            bytes: 0,
            syn_count: 0,
            udp_count: 0,
            icmp_count: 0,
            rst_count: 0,
            duration_secs: 0.001,
            packets_per_sec: 1000.0,
            bytes_per_packet: 0.0,
            unique_dest_ports: 1,
            dest_port_entropy: 0.0,
            timestamp_ms: 1_700_000_000_000,
        };
        assert!(
            detector
                .evaluate(&first_req, PolicyMode::Adaptive)
                .is_none(),
            "Single cold-start HTTP request must not trigger HttpFlood"
        );
    }
}
