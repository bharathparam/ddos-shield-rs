from datetime import datetime, timezone
from sqlalchemy import Column, Integer, String, Float, Boolean, DateTime, Text
from sqlalchemy.orm import declarative_base

Base = declarative_base()

class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    timestamp = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)
    source_ip = Column(String(45), index=True)
    attack_type = Column(String(50), index=True)
    is_attack = Column(Boolean, default=False)
    confidence = Column(Float)
    packets_per_sec = Column(Float)
    bytes_per_packet = Column(Float)
    action_taken = Column(String(50))
    details = Column(Text, nullable=True)
    # GeoIP enrichment
    country_code = Column(String(10), nullable=True)
    country_name = Column(String(100), nullable=True)
    # Multi-tenant tracking
    tenant_id = Column(Integer, nullable=True, index=True)

class BlacklistRecord(Base):
    __tablename__ = "blacklist_records"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    ip = Column(String(45), unique=True, index=True)
    reason = Column(String(255))
    added_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    expires_at = Column(DateTime(timezone=True), nullable=True)
    is_active = Column(Boolean, default=True)
    # GeoIP
    country_code = Column(String(10), nullable=True)

class ApiKey(Base):
    """Multi-tenant API key for third-party server agents."""
    __tablename__ = "api_keys"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    key_hash = Column(String(64), unique=True, index=True)
    owner_name = Column(String(100))
    server_url = Column(String(255), nullable=True)
    plan = Column(String(20), default="free")  # free, pro, enterprise
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    last_used = Column(DateTime(timezone=True), nullable=True)
    is_active = Column(Boolean, default=True)
    requests_today = Column(Integer, default=0)

class TenantEvent(Base):
    """Per-tenant event log for multi-server deployments."""
    __tablename__ = "tenant_events"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    tenant_id = Column(Integer, index=True)
    owner_name = Column(String(100))
    server_url = Column(String(255), nullable=True)
    event_type = Column(String(50))  # ATTACK_DETECTED, BLOCKED, MITIGATION_APPLIED
    severity = Column(String(20))    # LOW, MEDIUM, HIGH, CRITICAL
    source_ip = Column(String(45))
    attack_type = Column(String(50), nullable=True)
    confidence = Column(Float, nullable=True)
    country_code = Column(String(10), nullable=True)
    timestamp = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)
    details = Column(Text, nullable=True)

