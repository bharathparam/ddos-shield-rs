import os
from typing import List, Optional
from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import Field

class Settings(BaseSettings):
    PROJECT_NAME: str = "AI-Based DDoS Detection & Protection System"
    API_V1_STR: str = "/api/v1"
    DEV_MODE: bool = True
    
    # Security
    JWT_SECRET_KEY: str = "super-secret-ddos-protection-key-change-in-production"
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 1440
    
    # Database & Redis
    DATABASE_URL: str = "sqlite+aiosqlite:///./ddos_audit.db"
    REDIS_URL: str = "redis://localhost:6379/0"
    
    # Detection Thresholds
    RATE_LIMIT_PER_MINUTE: int = 100
    CONFIDENCE_THRESHOLD: float = 0.85
    PPS_THRESHOLD: int = 10000
    SYN_RATIO_THRESHOLD: float = 3.0
    ANOMALY_CUTOFF: float = -0.15
    
    # ── REVERSE PROXY ───────────────────────────────────────────────────
    # URL of the server to protect. Example: http://localhost:3000
    UPSTREAM_URL: str = ""
    # Email shown on the 403 block page (optional)
    CONTACT_EMAIL: str = ""
    
    # ── FIREWALL ENFORCEMENT ────────────────────────────────────────────
    # Set to true to write real iptables/pfctl rules (requires root/sudo)
    FIREWALL_ENABLED: bool = False
    
    # ── GEO BLOCKING ───────────────────────────────────────────────────
    # Comma-separated ISO country codes to auto-block. Example: "KP,IR"
    GEO_BLOCK_COUNTRIES: List[str] = []
    BLOCK_TOR_EXIT_NODES: bool = False

    # ── ALERTING ───────────────────────────────────────────────────────
    # Generic HTTP webhook (POST JSON on every attack)
    ALERT_WEBHOOK_URL: str = ""
    # Slack Incoming Webhook URL
    SLACK_WEBHOOK_URL: str = ""
    # Email alerts (requires SMTP config below)
    ALERT_EMAIL: str = ""
    SMTP_HOST: str = ""
    SMTP_PORT: int = 587
    SMTP_USER: str = ""
    SMTP_PASSWORD: str = ""
    SMTP_FROM: str = "ddos-shield@localhost"

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore"
    )

settings = Settings()
