from sqlalchemy import Column, Integer, String, Float, DateTime, Enum, JSON, ForeignKey, Text, Boolean
from sqlalchemy.orm import relationship
from datetime import datetime, timezone
import enum
from app.database import Base


class AlertSeverity(str, enum.Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"


class AlertStatus(str, enum.Enum):
    open = "open"
    investigating = "investigating"
    confirmed = "confirmed"
    false_positive = "false_positive"
    resolved = "resolved"


class AttackCategory(str, enum.Enum):
    # Network recon
    port_scan = "port_scan"
    # Credential attacks
    brute_force = "brute_force"
    # C2 / tunneling
    dns_tunneling = "dns_tunneling"
    beaconing = "beaconing"
    icmp_covert_channel = "icmp_covert_channel"
    malware_callback = "malware_callback"
    http_c2 = "http_c2"
    # Exfiltration
    data_exfiltration = "data_exfiltration"
    insider_threat = "insider_threat"
    # Lateral movement
    lateral_movement = "lateral_movement"
    # DDoS
    ddos = "ddos"
    # Web attacks
    exploit_attempt = "exploit_attempt"
    # Network abuse
    arp_spoofing = "arp_spoofing"
    # Resource abuse
    crypto_mining = "crypto_mining"
    # TLS
    tls_anomaly = "tls_anomaly"
    # Threat intel
    threat_intel_match = "threat_intel_match"
    # ML
    anomaly = "anomaly"
    unknown = "unknown"

# SQL to run once to add new enum values (idempotent):
# ALTER TYPE attackcategory ADD VALUE IF NOT EXISTS 'http_c2';
# ALTER TYPE attackcategory ADD VALUE IF NOT EXISTS 'exploit_attempt';
# ALTER TYPE attackcategory ADD VALUE IF NOT EXISTS 'arp_spoofing';
# ALTER TYPE attackcategory ADD VALUE IF NOT EXISTS 'crypto_mining';
# ALTER TYPE attackcategory ADD VALUE IF NOT EXISTS 'tls_anomaly';
# ALTER TYPE attackcategory ADD VALUE IF NOT EXISTS 'threat_intel_match';


class DetectionMethod(str, enum.Enum):
    signature = "signature"
    ml_supervised = "ml_supervised"
    ml_anomaly = "ml_anomaly"
    correlation = "correlation"
    threshold = "threshold"


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    flow_id = Column(Integer, ForeignKey("packet_flows.id"), index=True)
    session_id = Column(Integer, ForeignKey("capture_sessions.id"), index=True)
    case_id = Column(Integer, ForeignKey("cases.id"), index=True, nullable=True)

    # Classification
    title = Column(String(256), nullable=False)
    description = Column(Text)
    attack_category = Column(Enum(AttackCategory), index=True)
    severity = Column(Enum(AlertSeverity), index=True, default=AlertSeverity.medium)
    status = Column(Enum(AlertStatus), index=True, default=AlertStatus.open)
    detection_method = Column(Enum(DetectionMethod))

    # Source
    rule_id = Column(String(64))          # signature rule that fired
    rule_name = Column(String(256))
    ml_model = Column(String(64))
    confidence = Column(Float)
    anomaly_score = Column(Float)

    # Network context
    src_ip = Column(String(45), index=True)
    dst_ip = Column(String(45), index=True)
    src_port = Column(Integer)
    dst_port = Column(Integer)
    protocol = Column(String(16))

    # Evidence
    raw_evidence = Column(JSON)           # packet bytes, extracted fields, matched rule
    ioc_list = Column(JSON)               # indicators of compromise extracted
    mitre_technique = Column(String(32))  # MITRE ATT&CK technique ID
    mitre_tactic = Column(String(64))

    # Plain-language explanation for non-technical investigators
    investigator_summary = Column(Text)
    recommended_action = Column(Text)

    # Timestamps
    detected_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)
    first_seen = Column(DateTime(timezone=True))
    last_seen = Column(DateTime(timezone=True))
    occurrence_count = Column(Integer, default=1)

    # Investigator notes
    analyst_notes = Column(Text)
    assigned_to = Column(Integer, ForeignKey("users.id"), nullable=True)
    resolved_at = Column(DateTime(timezone=True))
    is_false_positive = Column(Boolean, default=False)

    flow = relationship("PacketFlow", back_populates="alerts")
    case = relationship("Case", back_populates="alerts")
