# Dataset Report — `ddos-shield-ai`

## Public Dataset Compatibility
- **CIC-DDoS2019 / CICIDS2017:** Contain L3/L4 flow statistics (packet rates, byte lengths, TCP flags, inter-arrival times) compatible with `Network15`, but require offline feature mapping and are not bundled in the repository due to dataset size and licensing.
- **HTTP6:** Trained on synthetic HTTP request-rate/byte-size distributions (`requests_per_sec`, `bytes_per_request`, `unique_dest_ports`, `dest_port_entropy`, `flow_duration`, `total_requests`). Real-world HTTP flood datasets (e.g., authorized production logs) are required before claiming production-grade HTTP accuracy.
