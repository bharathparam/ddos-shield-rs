"""
Alerting module: fires notifications on attacks, mitigations, and model drift.
Supports Email (SMTP), Slack webhooks, and generic HTTP webhooks.
"""
import asyncio
import json
import logging
from datetime import datetime
from typing import Any, Dict, Optional

logger = logging.getLogger(__name__)


class AlertManager:
    """
    Sends alerts to configured channels (email, Slack, webhook).
    Each channel is fire-and-forget — failures are logged but don't block.
    """

    def __init__(self):
        from core.config import settings
        self.settings = settings
        self._alert_count = 0

    async def send_alert(
        self,
        title: str,
        message: str,
        severity: str = "HIGH",  # LOW, MEDIUM, HIGH, CRITICAL
        event_data: Optional[Dict[str, Any]] = None,
    ):
        """Send alert to all configured channels asynchronously."""
        self._alert_count += 1
        payload = {
            "title": title,
            "message": message,
            "severity": severity,
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "alert_id": self._alert_count,
            **(event_data or {}),
        }
        logger.warning(f"[ALERT][{severity}] {title}: {message}")

        # Fire all channels concurrently
        tasks = []
        if getattr(self.settings, "ALERT_WEBHOOK_URL", ""):
            tasks.append(self._send_webhook(payload))
        if getattr(self.settings, "SLACK_WEBHOOK_URL", ""):
            tasks.append(self._send_slack(payload))
        if getattr(self.settings, "ALERT_EMAIL", "") and getattr(self.settings, "SMTP_HOST", ""):
            tasks.append(self._send_email(payload))

        if tasks:
            results = await asyncio.gather(*tasks, return_exceptions=True)
            for i, result in enumerate(results):
                if isinstance(result, Exception):
                    logger.error(f"[ALERT] Channel {i} failed: {result}")

    async def _send_webhook(self, payload: Dict[str, Any]):
        """POST alert payload to a generic webhook URL."""
        try:
            import httpx
            url = self.settings.ALERT_WEBHOOK_URL
            async with httpx.AsyncClient(timeout=5.0) as client:
                resp = await client.post(
                    url,
                    json=payload,
                    headers={"Content-Type": "application/json", "User-Agent": "DDoS-Shield/1.0"}
                )
                if resp.status_code >= 300:
                    logger.warning(f"[ALERT] Webhook returned {resp.status_code}")
        except Exception as e:
            raise RuntimeError(f"Webhook alert failed: {e}") from e

    async def _send_slack(self, payload: Dict[str, Any]):
        """Send a formatted Slack message via Incoming Webhook."""
        try:
            import httpx
            severity_emoji = {"LOW": "🟡", "MEDIUM": "🟠", "HIGH": "🔴", "CRITICAL": "🚨"}.get(
                payload.get("severity", "HIGH"), "🔴"
            )
            slack_payload = {
                "blocks": [
                    {
                        "type": "header",
                        "text": {
                            "type": "plain_text",
                            "text": f"{severity_emoji} DDoS Shield Alert: {payload['title']}"
                        }
                    },
                    {
                        "type": "section",
                        "fields": [
                            {"type": "mrkdwn", "text": f"*Severity:* {payload['severity']}"},
                            {"type": "mrkdwn", "text": f"*Time:* {payload['timestamp']}"},
                            {"type": "mrkdwn", "text": f"*Message:* {payload['message']}"},
                        ]
                    }
                ]
            }
            # Add attack details if present
            if "source_ip" in payload:
                slack_payload["blocks"].append({
                    "type": "section",
                    "fields": [
                        {"type": "mrkdwn", "text": f"*Source IP:* `{payload['source_ip']}`"},
                        {"type": "mrkdwn", "text": f"*Attack Type:* {payload.get('attack_type', 'Unknown')}"},
                        {"type": "mrkdwn", "text": f"*Confidence:* {payload.get('confidence', 0):.0%}"},
                        {"type": "mrkdwn", "text": f"*Action:* {payload.get('action', 'UNKNOWN')}"},
                    ]
                })

            url = self.settings.SLACK_WEBHOOK_URL
            async with httpx.AsyncClient(timeout=5.0) as client:
                await client.post(url, json=slack_payload)
        except Exception as e:
            raise RuntimeError(f"Slack alert failed: {e}") from e

    async def _send_email(self, payload: Dict[str, Any]):
        """Send email alert via SMTP (uses aiosmtplib if available, otherwise logs)."""
        try:
            import aiosmtplib
            from email.mime.text import MIMEText
            from email.mime.multipart import MIMEMultipart

            subject = f"[DDoS Shield] {payload['severity']} Alert: {payload['title']}"
            body = f"""
DDoS Shield Security Alert
==========================
Title:     {payload['title']}
Severity:  {payload['severity']}
Time:      {payload['timestamp']}
Message:   {payload['message']}

Event Details:
{json.dumps({k: v for k, v in payload.items() if k not in ['title', 'message', 'severity', 'timestamp']}, indent=2)}

---
This alert was generated automatically by DDoS Shield AI Protection System.
"""
            msg = MIMEMultipart()
            msg["From"] = getattr(self.settings, "SMTP_FROM", "ddos-shield@localhost")
            msg["To"] = self.settings.ALERT_EMAIL
            msg["Subject"] = subject
            msg.attach(MIMEText(body, "plain"))

            await aiosmtplib.send(
                msg,
                hostname=self.settings.SMTP_HOST,
                port=int(getattr(self.settings, "SMTP_PORT", 587)),
                username=getattr(self.settings, "SMTP_USER", ""),
                password=getattr(self.settings, "SMTP_PASSWORD", ""),
                use_tls=True,
            )
        except ImportError:
            logger.warning("[ALERT] aiosmtplib not installed — email alerts disabled. Run: pip install aiosmtplib")
        except Exception as e:
            raise RuntimeError(f"Email alert failed: {e}") from e


alert_manager = AlertManager()
