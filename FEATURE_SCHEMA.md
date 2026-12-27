# Feature Schemas — `ddos-shield-ai`

## 1. `Network15` (`models/ensemble.json`, `n_features = 15`)
1. `packets_per_sec` (pkt/s)
2. `bytes_per_packet` (bytes)
3. `syn_ratio` (0..1)
4. `ack_ratio` (0..1)
5. `udp_ratio` (0..1)
6. `icmp_ratio` (0..1)
7. `source_ip_entropy` (bits)
8. `dest_port_entropy` (bits)
9. `flow_duration` (s)
10. `packet_length_std` (bytes)
11. `inter_arrival_time_mean` (s)
12. `inter_arrival_time_std` (s)
13. `ttl_variance`
14. `flag_syn_count`
15. `flag_rst_count`

## 2. `HTTP6` (`models/http_ensemble.json`, `n_features = 6`)
1. `requests_per_sec` (req/s)
2. `bytes_per_request` (bytes)
3. `unique_dest_ports` (count)
4. `dest_port_entropy` (bits)
5. `flow_duration` (s)
6. `total_requests` (count)
