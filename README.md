# 🛡️ DDoS Shield AI (Rust-Powered)

A high-performance, modular network security library for Python powered by a native **Rust** core (**PyO3 + Maturin**).

## ⚡ Quick Start

```python
from fastapi import FastAPI
from ddos_shield import Shield

app = FastAPI()

shield = Shield(
    mode="monitor",
    ml_enabled=True,
    dashboard=True,
    dashboard_port=9090,
)
shield.protect(app)

@app.get("/")
def home():
    return {"message": "Hello World"}
```

Open `http://localhost:9090` for the embedded real-time SOC dashboard (no Node.js required).

## CLI

```bash
ddos-shield init
ddos-shield validate
ddos-shield status
ddos-shield benchmark
```

---


## 🚀 Key Features

*   **Ensemble ML Model Voting:** Predicts attacks using soft-averaging probability over Random Forest, XGBoost, and unsupervised Isolation Forest models.
*   **Live Promiscuous Packet Sniffer:** Directly aggregates TCP flags, handshake patterns, and traffic volumes into sliding window metrics.
*   **Two Modes of Attachment:**
    *   **Reverse Proxy Mode:** Acts as an inline security gateway forwarding filtered clean requests to your upstream server.
    *   **Distributed Agent Telemetry:** Run lightweight daemons (`ddos_agent.py`) on third-party servers to feed centralized analytics.
*   **Concept Drift Detection & Auto-Retraining:** Automatically detects statistical changes in traffic patterns and triggers background model retraining.
*   **Kernel-Level Mitigation:** Directly installs drop rules (`iptables` for Linux, `pfctl` for macOS, `netsh` for Windows).
*   **Attack Simulator Dashboard:** Standalone panel hosted at `/simulator` to test traffic thresholds with custom payloads.

---

## 📁 Repository Structure

```
.
├── main.py                     # Main FastAPI App Server & Page Routes
├── ddos_shield_cli.py          # Command Line System Launcher
├── pyproject.toml              # Build & Packaging configuration (pip installable)
├── Dockerfile                  # Container definition (dynamic PORT binding for Render)
├── docker-compose.yml          # Compose stack (NET_ADMIN & NET_RAW enabled)
├── render.yaml                 # 1-Click Render.com Deployment Configuration
├── dashboard.html              # Central Monitoring Dashboard UI
├── simulator.html              # Standalone Attack Simulator & Target Health Validator
├── static/
│   └── favicon.png             # Site Icon asset
├── core/
│   ├── packet_sniffer.py       # Scapy-based raw packet capture
│   ├── firewall.py             # OS-level packet drops (iptables/pfctl)
│   ├── mitigation_engine.py    # Autonomous blocking policy resolver
│   ├── geoip.py                # Local binary search IP-to-country lookup
│   └── redis_client.py         # Async Redis blacklist manager
├── ml/
│   ├── models.py               # Ensemble model definitions & fallbacks
│   ├── inference.py            # Non-blocking prediction pipeline
│   ├── drift_detector.py       # Feature mean-shift drift monitor
│   └── train.py                # Synthetic dataset generation & training script
├── api/
│   ├── websocket.py            # Real-time WebSocket alarm broadcaster
│   └── routes/                 # Stats, Health, Token, and Blacklist routers
└── agent/
    ├── ddos_agent.py           # Multi-tenant network telemetry client
    └── install.sh              # 1-Click installer script for external servers
```

---

## ⚡ Quick Start

### Prerequisites
Make sure you have **Docker** and **Docker Compose** installed, or Python 3.9+ with virtual environments.

### Option A: 1-Command Docker Deployment (Recommended)
This runs the full system including a local Redis cache:
```bash
docker compose up --build -d
```
*   **Dashboard URL:** `http://localhost:8000/`
*   **Simulator URL:** `http://localhost:8000/simulator`

*Note: The container uses `network_mode: host` to capture host interfaces and requires `cap_add: [NET_ADMIN, NET_RAW]` to write kernel iptables rules.*

---

### Option B: Local Installation via Python

1. **Clone and setup virtual environment:**
   ```bash
   python -m venv .venv
   source .venv/bin/activate  # On Windows: .venv\Scripts\activate
   pip install -e .
   ```

2. **Initialize models & download GeoIP dataset:**
   ```bash
   python ml/train.py
   python scripts/download_geoip.py
   ```

3. **Start the application using the CLI launcher:**
   ```bash
   # Run with raw promiscuous packet sniffing & OS firewall enabled (requires sudo/root)
   sudo ddos-shield --sniff --firewall
   ```

---

## 🔗 Protecting Your Upstream Server

To sit in front of an existing app server (e.g. running on port `3000`), launch DDoS Shield with the upstream flag:
```bash
ddos-shield --upstream http://localhost:3000 --firewall
```
Incoming requests on port `8000/proxy/*` are inspected; clean packets are forwarded to port `3000` with the validation header `X-DDoS-Shield: protected`, while flagged sources receive a `403 Access Blocked` page.

---

## 🧪 Testing with the Simulator
1. Open the simulator at `http://localhost:8000/simulator`.
2. Input your shield server base URL and click **Validate Target Health** to verify connectivity.
3. Choose an attack type (such as **TCP SYN Flood**) and click **Fire**.
4. Observe the live packet evaluation loop and ensemble classification logs in the simulator terminal.