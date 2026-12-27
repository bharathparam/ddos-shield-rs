"""
DDoS Shield Reverse Proxy
Sits in front of any upstream HTTP server, inspects traffic with ML,
and blocks attackers before they reach the protected server.
"""
import logging
import time
from typing import Optional
from fastapi import APIRouter, Request, Response
from fastapi.responses import HTMLResponse
import httpx

from core.config import settings
from core.redis_client import redis_manager
from proxy.connection_tracker import connection_tracker
from ml.inference import predict_traffic
from core.firewall import firewall

logger = logging.getLogger(__name__)

router = APIRouter(tags=["Reverse Proxy"])

# Load block page once at module level
_BLOCK_PAGE = None

def _get_block_page(ip: str, ttl: int = 3600, contact: str = "") -> str:
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>403 - Access Blocked | DDoS Shield</title>
<style>
  @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700&display=swap');
  * {{ margin: 0; padding: 0; box-sizing: border-box; }}
  body {{
    font-family: 'Inter', sans-serif;
    background: #0a0e1a;
    color: #e2e8f0;
    min-height: 100vh;
    display: flex;
    align-items: center;
    justify-content: center;
    background-image: radial-gradient(ellipse at 20% 50%, rgba(239,68,68,0.08) 0%, transparent 50%),
                      radial-gradient(ellipse at 80% 20%, rgba(99,102,241,0.08) 0%, transparent 50%);
  }}
  .card {{
    background: rgba(30,41,59,0.8);
    border: 1px solid rgba(239,68,68,0.3);
    border-radius: 16px;
    padding: 48px;
    max-width: 520px;
    width: 90%;
    text-align: center;
    backdrop-filter: blur(20px);
    box-shadow: 0 25px 50px rgba(0,0,0,0.5), 0 0 0 1px rgba(239,68,68,0.1);
  }}
  .shield-icon {{
    font-size: 64px;
    margin-bottom: 16px;
    animation: pulse 2s ease-in-out infinite;
  }}
  @keyframes pulse {{
    0%, 100% {{ transform: scale(1); }}
    50% {{ transform: scale(1.05); }}
  }}
  h1 {{ font-size: 28px; font-weight: 700; color: #ef4444; margin-bottom: 8px; }}
  .subtitle {{ color: #94a3b8; font-size: 15px; margin-bottom: 24px; }}
  .ip-badge {{
    display: inline-block;
    background: rgba(239,68,68,0.15);
    border: 1px solid rgba(239,68,68,0.3);
    border-radius: 8px;
    padding: 8px 16px;
    font-family: monospace;
    font-size: 14px;
    color: #fca5a5;
    margin-bottom: 24px;
  }}
  .reason-box {{
    background: rgba(15,23,42,0.6);
    border-radius: 8px;
    padding: 16px;
    margin-bottom: 24px;
    font-size: 13px;
    color: #94a3b8;
    line-height: 1.6;
    text-align: left;
  }}
  .timer {{ font-size: 13px; color: #64748b; margin-bottom: 16px; }}
  .timer span {{ color: #f59e0b; font-weight: 600; }}
  .contact {{ font-size: 12px; color: #475569; }}
  .contact a {{ color: #6366f1; text-decoration: none; }}
  .powered-by {{
    margin-top: 24px;
    padding-top: 16px;
    border-top: 1px solid rgba(255,255,255,0.05);
    font-size: 11px;
    color: #334155;
  }}
  .powered-by strong {{ color: #475569; }}
</style>
</head>
<body>
<div class="card">
  <div class="shield-icon">🛡️</div>
  <h1>Access Blocked</h1>
  <p class="subtitle">Your connection has been flagged as a potential threat</p>
  <div class="ip-badge">IP: {ip}</div>
  <div class="reason-box">
    <strong style="color:#e2e8f0">Reason:</strong> Our AI-based DDoS protection system detected 
    anomalous traffic patterns originating from your IP address consistent with a distributed 
    denial-of-service attack (high packet rate, abnormal SYN ratio, or volumetric flooding).
  </div>
  <p class="timer">Block expires in <span id="timer">--:--</span></p>
  {"<p class='contact'>If you believe this is an error, contact <a href='mailto:" + contact + "'>" + contact + "</a></p>" if contact else ""}
  <div class="powered-by">Protected by <strong>DDoS Shield AI</strong></div>
</div>
<script>
  let ttl = {ttl};
  const el = document.getElementById('timer');
  function fmt(s) {{ return Math.floor(s/60)+':'+(s%60).toString().padStart(2,'0'); }}
  el.textContent = fmt(ttl);
  const t = setInterval(() => {{
    ttl--;
    if (ttl <= 0) {{ clearInterval(t); el.textContent = '00:00'; }}
    else el.textContent = fmt(ttl);
  }}, 1000);
</script>
</body>
</html>"""


async def _is_ip_blocked(ip: str) -> bool:
    """Check Redis blacklist before doing ML inference."""
    try:
        r = await redis_manager.get_client()
        if r is None:
            return False
        return await r.exists(f"blacklist:{ip}") > 0
    except Exception:
        return False


@router.api_route(
    "/proxy/{path:path}",
    methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"],
    include_in_schema=False,
)
async def reverse_proxy_handler(request: Request, path: str):
    """
    Main reverse proxy handler. All traffic to /proxy/* is inspected 
    and forwarded to UPSTREAM_URL if clean.
    """
    upstream_url = settings.UPSTREAM_URL
    if not upstream_url:
        return Response(
            content='{"error": "No UPSTREAM_URL configured. Set UPSTREAM_URL in .env"}',
            status_code=503,
            media_type="application/json"
        )

    client_ip = _get_client_ip(request)
    
    # Fast path: check Redis blacklist first (no ML inference needed)
    if await _is_ip_blocked(client_ip):
        logger.warning(f"[PROXY] Blocked listed IP attempt: {client_ip} → {path}")
        return HTMLResponse(
            content=_get_block_page(client_ip, ttl=3600, contact=settings.CONTACT_EMAIL),
            status_code=403
        )

    # Record this request in connection tracker
    body = await request.body()
    await connection_tracker.record_request(
        ip=client_ip,
        byte_count=len(body) + len(str(request.headers)),
        is_syn_like=(request.method == "GET" and not request.headers.get("cookie"))
    )

    # Get flow features from tracker
    features = await connection_tracker.get_flow_features(client_ip)

    # Run ML inference
    try:
        result = await predict_traffic(features)
        
        if result.get("is_attack") and result.get("confidence", 0) >= settings.CONFIDENCE_THRESHOLD:
            attack_type = result.get("attack_type", "UNKNOWN")
            logger.warning(
                f"[PROXY] BLOCKED {client_ip} | {attack_type} | "
                f"conf={result['confidence']:.2f} | action={result['action']}"
            )
            # Apply firewall rule
            await firewall.block_ip(client_ip, reason=f"AI detection: {attack_type}")
            
            return HTMLResponse(
                content=_get_block_page(client_ip, ttl=3600, contact=settings.CONTACT_EMAIL),
                status_code=403,
                headers={
                    "X-DDoS-Shield": "BLOCKED",
                    "X-Attack-Type": attack_type,
                    "X-Block-Reason": f"DDoS Shield AI: {attack_type}",
                }
            )
    except Exception as e:
        logger.error(f"[PROXY] ML inference error for {client_ip}: {e}")
        # Fail open — let traffic through if inference fails

    # Forward to upstream
    try:
        target_url = f"{upstream_url.rstrip('/')}/{path}"
        if request.url.query:
            target_url += f"?{request.url.query}"

        # Build forward headers (strip hop-by-hop)
        headers = dict(request.headers)
        headers.pop("host", None)
        headers.pop("transfer-encoding", None)
        headers["X-Forwarded-For"] = client_ip
        headers["X-Forwarded-Proto"] = request.url.scheme
        headers["X-DDoS-Shield"] = "protected"

        async with httpx.AsyncClient(timeout=30.0, follow_redirects=True) as client:
            upstream_response = await client.request(
                method=request.method,
                url=target_url,
                headers=headers,
                content=body,
            )

        return Response(
            content=upstream_response.content,
            status_code=upstream_response.status_code,
            headers={
                **dict(upstream_response.headers),
                "X-DDoS-Shield": "protected",
                "X-Shield-Latency": str(upstream_response.elapsed.microseconds // 1000) + "ms"
                    if hasattr(upstream_response, 'elapsed') and upstream_response.elapsed else "0ms",
            },
            media_type=upstream_response.headers.get("content-type"),
        )

    except httpx.ConnectError:
        logger.error(f"[PROXY] Cannot reach upstream {upstream_url}")
        return Response(
            content='{"error": "Upstream server unreachable"}',
            status_code=502,
            media_type="application/json"
        )
    except httpx.TimeoutException:
        return Response(
            content='{"error": "Upstream request timed out"}',
            status_code=504,
            media_type="application/json"
        )


def _get_client_ip(request: Request) -> str:
    """Extract real client IP, handling X-Forwarded-For from load balancers."""
    forwarded_for = request.headers.get("X-Forwarded-For")
    if forwarded_for:
        return forwarded_for.split(",")[0].strip()
    real_ip = request.headers.get("X-Real-IP")
    if real_ip:
        return real_ip
    return request.client.host if request.client else "0.0.0.0"
