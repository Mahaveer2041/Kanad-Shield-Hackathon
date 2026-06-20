from sqlalchemy import Column, Integer, String, DateTime, Enum, Text, ForeignKey, BigInteger, Boolean
from sqlalchemy.orm import relationship
from datetime import datetime, timezone
import enum
from app.database import Base


class EvidenceType(str, enum.Enum):
    pcap_file = "pcap_file"
    packet_extract = "packet_extract"
    flow_record = "flow_record"
    alert_record = "alert_record"
    screenshot = "screenshot"
    report = "report"
    log_file = "log_file"
    session_reconstruction = "session_reconstruction"


class Evidence(Base):
    """
    Tamper-evident evidence record.
    Each item has a SHA-256 hash computed at ingestion time.
    Any modification will invalidate the hash — chain of custody preserved.
    """
    __tablename__ = "evidence"

    id = Column(Integer, primary_key=True, index=True)
    case_id = Column(Integer, ForeignKey("cases.id"), index=True)
    alert_id = Column(Integer, ForeignKey("alerts.id"), nullable=True)
    flow_id = Column(Integer, ForeignKey("packet_flows.id"), nullable=True)

    evidence_number = Column(String(64), unique=True, index=True)  # E-CCB-2024-000001
    evidence_type = Column(Enum(EvidenceType), nullable=False)

    title = Column(String(256), nullable=False)
    description = Column(Text)

    # File reference
    filename = Column(String(512))
    storage_path = Column(String(1024))
    file_size_bytes = Column(BigInteger)

    # Tamper detection
    sha256_hash = Column(String(64), nullable=False)
    md5_hash = Column(String(32))
    hash_verified = Column(Boolean, default=True)
    last_verified_at = Column(DateTime(timezone=True))

    # Chain of custody
    collected_by_id = Column(Integer, ForeignKey("users.id"))
    collected_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    collection_method = Column(String(128))  # "live_capture", "pcap_import", "system_extract"
    collection_notes = Column(Text)

    # Provenance
    source_device = Column(String(256))
    source_ip = Column(String(45))
    network_interface = Column(String(64))

    # Legal
    is_sealed = Column(Boolean, default=False)  # once sealed, no edits allowed
    sealed_at = Column(DateTime(timezone=True))
    sealed_by_id = Column(Integer, ForeignKey("users.id"))

    case = relationship("Case", back_populates="evidence_items")
    collected_by = relationship("User", foreign_keys=[collected_by_id])
    custody_log = relationship("CustodyLog", back_populates="evidence", cascade="all, delete-orphan")


class CustodyLog(Base):
    """Every access or transfer of an evidence item is logged here."""
    __tablename__ = "custody_logs"

    id = Column(Integer, primary_key=True, index=True)
    evidence_id = Column(Integer, ForeignKey("evidence.id"), index=True)
    user_id = Column(Integer, ForeignKey("users.id"))
    action = Column(String(64))       # "created", "accessed", "exported", "transferred", "verified"
    action_detail = Column(Text)
    ip_address = Column(String(45))
    timestamp = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

    evidence = relationship("Evidence", back_populates="custody_log")
    user = relationship("User")


class AuditLog(Base):
    """System-wide audit trail for all user actions."""
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), index=True)
    action = Column(String(128), nullable=False)
    resource_type = Column(String(64))
    resource_id = Column(String(64))
    details = Column(Text)
    ip_address = Column(String(45))
    user_agent = Column(String(512))
    timestamp = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)

    user = relationship("User", back_populates="audit_logs")
