# Known limitations — native public alpha candidate

1. Network agent: the Rust IPv4/IPv6 packet parser is tested; live NIC capture is not implemented in the native agent. Network15 inference is exercised using supplied events, not live NIC traffic.
2. Middleware operates on HTTP request metadata. It cannot stop traffic that saturates an upstream link, nor provide verified kernel-level mitigation.
3. HTTP6 and Network15 inference are asynchronous; model-quality evidence is synthetic. Public intrusion dataset validation and production false-positive evaluation are outstanding.
4. The embedded dashboard polls; it has no built-in TLS or RBAC. It defaults to loopback, and the high-level Python API starts it without a bearer token. Native bearer authentication protects stats and threats, not the health/index endpoints. Do not expose it publicly.
5. Legacy Python server, simulator, reverse proxy, distributed telemetry and firewall functionality are outside the verified native alpha scope.
6. Full fuzzing, prolonged concurrency and soak testing, and production-grade protection are not established. The package is an alpha and should be evaluated in monitor mode on authorized services.
