import asyncio
import logging
import os
import random
from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

from core.config import settings
from core.redis_client import redis_manager
from core.security import create_access_token
from core.firewall import firewall
from core.geoip import geoip
from db.session import init_db
from ml.models import model_ensemble
from ml.inference import predict_traffic

from api.routes import traffic, blacklist, stats, mitigation, model, health
from api.routes import keys as keys_router
from api import websocket
from proxy import reverse_proxy

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s")
logger = logging.getLogger(__name__)

BASE_DIR = Path(__file__).parent

limiter = Limiter(key_func=get_remote_address, default_limits=[f"{settings.RATE_LIMIT_PER_MINUTE}/minute"])

async def simulate_live_traffic_task():
    """Background task simulating real-time network traffic ingestion when DEV_MODE=true."""
    logger.info("Starting background live traffic simulator task (DEV_MODE=True)...")
    ips = ["192.168.1.50", "10.0.0.184", "172.16.0.99", "203.0.113.5", "198.51.100.8", "192.0.2.120"]
    while True:
        try:
            await asyncio.sleep(2.0)
            source_ip = random.choice(ips)
            is_spike = random.random() > 0.7
            pps = float(random.randint(25000, 75000)) if is_spike else float(random.randint(1000, 8000))
            syn_ratio = float(random.uniform(2.0, 5.0)) if is_spike else float(random.uniform(0.05, 0.2))

            flow_payload = {
                "source_ip": source_ip,
                "packets_per_sec": pps,
                "bytes_per_packet": float(random.randint(40, 1500)),
                "syn_ratio": syn_ratio,
                "udp_ratio": float(random.uniform(0.01, 0.5)),
                "window_size": "5s"
            }
            await predict_traffic(flow_payload)
        except asyncio.CancelledError:
            logger.info("Traffic simulator task stopped.")
            break
        except Exception as e:
            logger.error(f"Error in traffic simulation background loop: {e}")
            await asyncio.sleep(5.0)

@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info(f"Starting {settings.PROJECT_NAME}...")
    await init_db()
    await redis_manager.connect()
    model_ensemble.load_models()

    geo_db = os.path.join("data", "geoip_country.csv")
    if not os.path.exists(geo_db):
        logger.warning("[GEOIP] Database missing. Run: python scripts/download_geoip.py for GeoIP features.")
    
    if settings.UPSTREAM_URL:
        logger.info(f"[PROXY] Reverse proxy ACTIVE → protecting {settings.UPSTREAM_URL}")
    else:
        logger.info("[PROXY] No UPSTREAM_URL set. Proxy mode inactive (set UPSTREAM_URL in .env to activate).")
    
    logger.info(f"[FIREWALL] Mode: {'ENFORCEMENT' if settings.FIREWALL_ENABLED else 'DRY-RUN'}")

    # Start promiscuous packet sniffer if enabled
    if os.environ.get("SNIFF_ENABLED") == "true":
        from core.packet_sniffer import packet_sniffer
        loop = asyncio.get_running_loop()
        packet_sniffer.start(loop=loop)
        logger.info("[SNIFFER] Real-time promiscuous packet sniffer attached to NIC.")

    traffic_task = None
    if settings.DEV_MODE:
        traffic_task = asyncio.create_task(simulate_live_traffic_task())
        
    yield
    
    if os.environ.get("SNIFF_ENABLED") == "true":
        from core.packet_sniffer import packet_sniffer
        packet_sniffer.stop()

    if traffic_task:
        traffic_task.cancel()
    await redis_manager.close()
    logger.info("Application shutdown complete.")

app = FastAPI(
    title=settings.PROJECT_NAME,
    description="AI-based DDoS detection and protection system with reverse proxy, multi-tenant API keys, GeoIP, and real-time alerting.",
    version="2.0.0",
    openapi_url=f"{settings.API_V1_STR}/openapi.json",
    lifespan=lifespan
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount assets directory for React build
react_assets = BASE_DIR / "frontend" / "dist" / "assets"
if react_assets.exists():
    app.mount("/assets", StaticFiles(directory=str(react_assets)), name="assets")

static_dir = BASE_DIR / "static"
static_dir.mkdir(exist_ok=True)
app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

@app.get("/", response_class=HTMLResponse, tags=["Pages"])
async def serve_dashboard():
    """Main monitoring dashboard (Vite React Build)."""
    react_index = BASE_DIR / "frontend" / "dist" / "index.html"
    if react_index.exists():
        return HTMLResponse(content=react_index.read_text(encoding="utf-8"))
    # Fallback to legacy dashboard.html if React build is missing
    dashboard_path = BASE_DIR / "dashboard.html"
    if dashboard_path.exists():
        return HTMLResponse(content=dashboard_path.read_text(encoding="utf-8"))
    return HTMLResponse("<h1>Dashboard not found</h1>", status_code=404)

@app.get("/simulator", response_class=HTMLResponse, tags=["Pages"])
async def serve_simulator():
    """Standalone attack simulator — opens in its own tab."""
    sim_path = BASE_DIR / "simulator.html"
    if sim_path.exists():
        return HTMLResponse(content=sim_path.read_text(encoding="utf-8"))
    return HTMLResponse("<h1>Simulator not found</h1>", status_code=404)

@app.get("/favicon.ico", include_in_schema=False)
async def serve_favicon():
    """Route root-level favicon.ico requests to the static favicon asset."""
    fav_path = BASE_DIR / "static" / "favicon.png"
    if fav_path.exists():
        return FileResponse(str(fav_path))
    return HTMLResponse("Not found", status_code=404)

@app.get("/agent/install.sh", tags=["Agent"])
async def serve_agent_installer():
    path = BASE_DIR / "agent" / "install.sh"
    if path.exists():
        return FileResponse(str(path), media_type="text/x-shellscript")
    return HTMLResponse("Not found", status_code=404)

@app.get("/agent/ddos_agent.py", tags=["Agent"])
async def serve_agent_script():
    path = BASE_DIR / "agent" / "ddos_agent.py"
    if path.exists():
        return FileResponse(str(path), media_type="text/x-python")
    return HTMLResponse("Not found", status_code=404)

@app.post(f"{settings.API_V1_STR}/token", tags=["Auth"])
async def login_for_access_token():
    token = create_access_token(data={"sub": "admin", "role": "administrator"})
    return {"access_token": token, "token_type": "bearer"}

app.include_router(traffic.router, prefix=settings.API_V1_STR)
app.include_router(blacklist.router, prefix=settings.API_V1_STR)
app.include_router(stats.router, prefix=settings.API_V1_STR)
app.include_router(mitigation.router, prefix=settings.API_V1_STR)
app.include_router(model.router, prefix=settings.API_V1_STR)
app.include_router(health.router)
app.include_router(websocket.router)
app.include_router(keys_router.router, prefix=settings.API_V1_STR)
app.include_router(reverse_proxy.router)

if __name__ == "__main__":
    import uvicorn
    port = int(os.environ.get("PORT", 8000))
    reload_mode = os.environ.get("RENDER", "") == ""
    uvicorn.run("main:app", host="0.0.0.0", port=port, reload=reload_mode)
