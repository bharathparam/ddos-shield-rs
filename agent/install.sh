#!/usr/bin/env bash
# ============================================================
# DDoS Shield Agent Installer
# Usage: curl -sL http://<your-shield-host>/install.sh | bash
# ============================================================
set -e

AGENT_URL="${SHIELD_URL:-http://localhost:8000}"
INSTALL_DIR="/opt/ddos-shield-agent"
SERVICE_NAME="ddos-shield-agent"
PYTHON_MIN="3.8"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

banner() {
  echo ""
  echo -e "${BLUE}╔═══════════════════════════════════════════╗${NC}"
  echo -e "${BLUE}║   🛡️  DDoS Shield Agent Installer v2.0   ║${NC}"
  echo -e "${BLUE}╚═══════════════════════════════════════════╝${NC}"
  echo ""
}

check_root() {
  if [[ $EUID -ne 0 ]]; then
    echo -e "${RED}❌ This script must be run as root (sudo bash install.sh)${NC}"
    exit 1
  fi
}

check_python() {
  if ! command -v python3 &>/dev/null; then
    echo -e "${YELLOW}⚠️  Python 3 not found. Installing...${NC}"
    if command -v apt-get &>/dev/null; then
      apt-get install -y python3 python3-pip
    elif command -v yum &>/dev/null; then
      yum install -y python3 python3-pip
    else
      echo -e "${RED}❌ Cannot auto-install Python. Please install Python 3.8+ manually.${NC}"
      exit 1
    fi
  fi
  echo -e "${GREEN}✅ Python 3 found: $(python3 --version)${NC}"
}

install_deps() {
  echo -e "${BLUE}Installing Python dependencies...${NC}"
  pip3 install --quiet httpx psutil
  echo -e "${GREEN}✅ Dependencies installed${NC}"
}

get_config() {
  echo ""
  echo -e "${YELLOW}Configure the DDoS Shield Agent:${NC}"
  echo ""
  
  read -rp "Shield API URL (e.g. http://10.0.0.1:8000): " SHIELD_URL
  SHIELD_URL="${SHIELD_URL:-http://localhost:8000}"
  
  read -rp "Your API Key (starts with shield_): " API_KEY
  
  if [[ -z "$API_KEY" ]] || [[ "$API_KEY" != shield_* ]]; then
    echo -e "${RED}❌ Invalid API key. Keys must start with 'shield_'${NC}"
    echo -e "   Generate one at: $SHIELD_URL/api/v1/keys (requires admin JWT)"
    exit 1
  fi
  
  read -rp "Server name (press Enter for hostname): " SERVER_NAME
  SERVER_NAME="${SERVER_NAME:-$(hostname)}"
  
  read -rp "Monitoring interval in seconds (default: 5): " INTERVAL
  INTERVAL="${INTERVAL:-5}"
}

download_agent() {
  echo -e "${BLUE}Downloading DDoS Shield Agent...${NC}"
  mkdir -p "$INSTALL_DIR"
  
  # Try to download from Shield server first
  if curl -sL --fail "$SHIELD_URL/agent/ddos_agent.py" -o "$INSTALL_DIR/ddos_agent.py" 2>/dev/null; then
    echo -e "${GREEN}✅ Agent downloaded from Shield server${NC}"
  else
    echo -e "${YELLOW}⚠️  Could not download from Shield server. Creating embedded agent...${NC}"
    # Minimal embedded fallback (will be replaced if Shield server serves the file)
    cat > "$INSTALL_DIR/ddos_agent.py" << 'PYEOF'
import asyncio, httpx, time, argparse, platform, signal, sys, logging
logging.basicConfig(level=logging.INFO, format="%(asctime)s [AGENT] %(levelname)s %(message)s")
logger = logging.getLogger("ddos_agent")
try:
    import psutil; HAS_PSUTIL = True
except: HAS_PSUTIL = False

async def run(api_key, shield_url, server_name, interval):
    logger.info(f"DDoS Shield Agent | Shield: {shield_url} | Server: {server_name}")
    prev = None; prev_t = None
    while True:
        try:
            if HAS_PSUTIL:
                c = psutil.net_io_counters()
                now = time.time()
                if prev:
                    dt = now - prev_t
                    pps = (c.packets_recv - prev.packets_recv) / dt
                    bpp = ((c.bytes_recv - prev.bytes_recv) / max(c.packets_recv - prev.packets_recv, 1))
                    payload = {"source_ip": "0.0.0.0", "packets_per_sec": round(pps,2),
                               "bytes_per_packet": round(min(bpp,1500),2), "syn_ratio": 0.1,
                               "udp_ratio": 0.05, "window_size": f"{interval}s"}
                    async with httpx.AsyncClient(timeout=10) as client:
                        r = await client.post(f"{shield_url}/api/v1/analyze/traffic", json=payload,
                            headers={"X-Shield-API-Key": api_key, "X-Server-Name": server_name})
                        if r.status_code == 200:
                            d = r.json()
                            if d.get("is_attack"): logger.warning(f"ATTACK: {d}")
                            else: logger.info(f"NORMAL | pps={pps:.0f}")
                prev = c; prev_t = now
        except Exception as e: logger.error(e)
        await asyncio.sleep(interval)

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--api-key", required=True)
    p.add_argument("--shield-url", default="http://localhost:8000")
    p.add_argument("--server-name", default=platform.node())
    p.add_argument("--interval", type=int, default=5)
    a = p.parse_args()
    asyncio.run(run(a.api_key, a.shield_url, a.server_name, a.interval))
PYEOF
  fi
}

write_service() {
  echo -e "${BLUE}Installing systemd service...${NC}"
  cat > "/etc/systemd/system/${SERVICE_NAME}.service" << EOF
[Unit]
Description=DDoS Shield Agent — Network Monitoring
After=network.target

[Service]
Type=simple
User=root
ExecStart=$(which python3) ${INSTALL_DIR}/ddos_agent.py --api-key ${API_KEY} --shield-url ${SHIELD_URL} --server-name "${SERVER_NAME}" --interval ${INTERVAL}
Restart=always
RestartSec=10
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
  systemctl enable "$SERVICE_NAME"
  systemctl start "$SERVICE_NAME"
  
  echo -e "${GREEN}✅ Service installed and started${NC}"
}

print_success() {
  echo ""
  echo -e "${GREEN}╔═══════════════════════════════════════════╗${NC}"
  echo -e "${GREEN}║         ✅ Installation Complete!         ║${NC}"
  echo -e "${GREEN}╚═══════════════════════════════════════════╝${NC}"
  echo ""
  echo -e "  Server:     ${YELLOW}${SERVER_NAME}${NC}"
  echo -e "  Shield API: ${YELLOW}${SHIELD_URL}${NC}"
  echo -e "  Interval:   ${YELLOW}${INTERVAL}s${NC}"
  echo ""
  echo -e "  Useful commands:"
  echo -e "  ${BLUE}sudo systemctl status ${SERVICE_NAME}${NC}"
  echo -e "  ${BLUE}sudo journalctl -u ${SERVICE_NAME} -f${NC}"
  echo -e "  ${BLUE}sudo systemctl stop ${SERVICE_NAME}${NC}"
  echo ""
}

# Main
banner
check_root
check_python
install_deps
get_config
download_agent
write_service
print_success
