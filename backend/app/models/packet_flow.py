from sqlalchemy import Column, Integer, String, Float, BigInteger, DateTime, Enum, JSON, ForeignKey, Text
from sqlalchemy.orm import relationship
from datetime import datetime, timezone
import enum
from app.database import Base


class Protocol(str, enum.Enum):
    TCP = "TCP"
    UDP = "UDP"
    ICMP = "ICMP"
    ICMPv6 = "ICMPv6"
    ARP = "ARP"
    DNS = "DNS"
    HTTP = "HTTP"
    HTTPS = "HTTPS"
    FTP = "FTP"
    SMTP = "SMTP"
    SMB = "SMB"
    RDP = "RDP"
    SSH = "SSH"
    DHCP = "DHCP"
    NTP = "NTP"
    OTHER = "OTHER"


class PacketFlow(Base):
    """Aggregated 5-tuple network flow record."""
    __tablename__ = "packet_flows"

    id = Column(Integer, primary_key=True, index=True)
    session_id = Column(Integer, ForeignKey("capture_sessions.id"), index=True)

    # 5-tuple
    src_ip = Column(String(45), index=True, nullable=False)
    dst_ip = Column(String(45), index=True, nullable=False)
    src_port = Column(Integer)
    dst_port = Column(Integer, index=True)
    protocol = Column(Enum(Protocol), index=True)

    # Timing
    start_time = Column(DateTime(timezone=True), index=True)
    end_time = Column(DateTime(timezone=True))
    duration_ms = Column(Float)

    # Volume
    fwd_packets = Column(Integer, default=0)
    bwd_packets = Column(Integer, default=0)
    fwd_bytes = Column(BigInteger, default=0)
    bwd_bytes = Column(BigInteger, default=0)

    # Packet size stats
    pkt_len_mean = Column(Float)
    pkt_len_std = Column(Float)
    pkt_len_min = Column(Integer)
    pkt_len_max = Column(Integer)

    # Inter-arrival time stats (microseconds)
    iat_mean = Column(Float)
    iat_std = Column(Float)
    iat_min = Column(Float)
    iat_max = Column(Float)

    # TCP flags
    syn_count = Column(Integer, default=0)
    ack_count = Column(Integer, default=0)
    fin_count = Column(Integer, default=0)
    rst_count = Column(Integer, default=0)
    psh_count = Column(Integer, default=0)

    # Derived
    bytes_per_second = Column(Float)
    packets_per_second = Column(Float)

    # Application layer (decoded from DPI)
    app_protocol = Column(String(32))
    app_data = Column(JSON)  # decoded fields: HTTP method/URL, DNS query, etc.

    # Geo
    src_country = Column(String(64))
    dst_country = Column(String(64))
    src_asn = Column(String(128))
    dst_asn = Column(String(128))

    # ML features cache
    ml_features = Column(JSON)
    anomaly_score = Column(Float)
    predicted_attack = Column(String(64))
    ml_confidence = Column(Float)

    alerts = relationship("Alert", back_populates="flow")


class CaptureSession(Base):
    """A single live capture session or PCAP file import."""
    __tablename__ = "capture_sessions"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(256), nullable=False)
    description = Column(Text)
    session_type = Column(String(16))  # "live" or "pcap"
    interface = Column(String(64))
    pcap_filename = Column(String(512))
    pcap_storage_path = Column(String(1024))
    pcap_sha256 = Column(String(64))          # tamper detection
    pcap_size_bytes = Column(BigInteger)

    started_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    ended_at = Column(DateTime(timezone=True))
    total_packets = Column(BigInteger, default=0)
    total_bytes = Column(BigInteger, default=0)
    total_flows = Column(Integer, default=0)
    status = Column(String(32), default="running")  # running, completed, failed, analysing

    filter_expression = Column(String(512))
    initiated_by = Column(Integer, ForeignKey("users.id"))

    flows = relationship("PacketFlow", backref="session")
    alerts = relationship("Alert", backref="capture_session")
