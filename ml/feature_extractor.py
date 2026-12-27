from typing import Dict, Any, List
import numpy as np

FEATURE_NAMES = [
    "packets_per_sec",
    "bytes_per_packet",
    "syn_ratio",
    "ack_ratio",
    "udp_ratio",
    "icmp_ratio",
    "source_ip_entropy",
    "dest_port_entropy",
    "flow_duration",
    "packet_length_std",
    "inter_arrival_time_mean",
    "inter_arrival_time_std",
    "ttl_variance",
    "flag_syn_count",
    "flag_rst_count",
]

class FeatureExtractor:
    def extract_features(self, raw_input: Dict[str, Any]) -> np.ndarray:
        """
        Extracts a normalized 15-element feature vector from raw dictionary input.
        Fills defaults for missing features.
        """
        pps = float(raw_input.get("packets_per_sec", raw_input.get("pps", 100)))
        bpp = float(raw_input.get("bytes_per_packet", raw_input.get("bpp", 500)))
        syn_cnt = float(raw_input.get("syn_count", raw_input.get("flag_syn_count", 0.0)))
        syn_ratio = float(raw_input.get("syn_ratio", (syn_cnt / pps) if pps > 0 and syn_cnt > 0 else 0.1))
        ack_ratio = float(raw_input.get("ack_ratio", 0.05 if syn_ratio > 1.0 else 0.8))
        udp_ratio = float(raw_input.get("udp_ratio", 0.05))
        icmp_ratio = float(raw_input.get("icmp_ratio", 0.01))
        ip_entropy = float(raw_input.get("source_ip_entropy", 1.1 if pps > 10000 else 4.5))
        port_entropy = float(raw_input.get("dest_port_entropy", 1.0 if pps > 10000 else 3.5))
        duration = float(raw_input.get("flow_duration", 30.0 if pps > 10000 else 5.0))
        pkt_len_std = float(raw_input.get("packet_length_std", 30.0 if pps > 10000 else 200.0))
        
        # Inter-arrival time (1 / pps)
        calculated_iat_mean = (1.0 / pps) if pps > 0 else 0.1
        iat_mean = float(raw_input.get("inter_arrival_time_mean", calculated_iat_mean))
        iat_std = float(raw_input.get("inter_arrival_time_std", iat_mean * 0.1))
        ttl_var = float(raw_input.get("ttl_variance", 0.1 if pps > 10000 else 1.5))
        if syn_cnt == 0.0:
            syn_cnt = pps * syn_ratio
        rst_cnt = float(raw_input.get("rst_count", raw_input.get("flag_rst_count", 0.0)))

        features = [
            pps, bpp, syn_ratio, ack_ratio, udp_ratio, icmp_ratio,
            ip_entropy, port_entropy, duration, pkt_len_std,
            iat_mean, iat_std, ttl_var, syn_cnt, rst_cnt
        ]
        return np.array(features, dtype=np.float32).reshape(1, -1)

feature_extractor = FeatureExtractor()
