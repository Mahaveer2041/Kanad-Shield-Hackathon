from pydantic import BaseModel
from typing import Optional, List, Any
from datetime import datetime


class CaptureStartRequest(BaseModel):
    name: str
    interface: str = "eth0"
    filter_expression: Optional[str] = None
    description: Optional[str] = None
    case_id: Optional[int] = None


class CaptureSessionOut(BaseModel):
    id: int
    name: str
    description: Optional[str] = None
    session_type: str
    interface: Optional[str] = None
    pcap_filename: Optional[str] = None
    pcap_sha256: Optional[str] = None
    pcap_size_bytes: Optional[int] = None
    started_at: datetime
    ended_at: Optional[datetime] = None
    total_packets: int
    total_bytes: int
    total_flows: int
    status: str
    filter_expression: Optional[str] = None

    class Config:
        from_attributes = True


class FlowOut(BaseModel):
    id: int
    session_id: Optional[int] = None
    src_ip: str
    dst_ip: str
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: Optional[str] = None
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None
    duration_ms: Optional[float] = None
    fwd_packets: int = 0
    bwd_packets: int = 0
    fwd_bytes: int = 0
    bwd_bytes: int = 0
    bytes_per_second: Optional[float] = None
    app_protocol: Optional[str] = None
    app_data: Optional[Any] = None
    src_country: Optional[str] = None
    dst_country: Optional[str] = None
    anomaly_score: Optional[float] = None
    predicted_attack: Optional[str] = None

    class Config:
        from_attributes = True


class PacketInspect(BaseModel):
    """Single packet DPI result."""
    index: int
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: str
    length: int
    ttl: Optional[int] = None
    flags: Optional[str] = None
    payload_hex: Optional[str] = None
    payload_ascii: Optional[str] = None
    decoded_layer: Optional[str] = None  # "HTTP", "DNS", etc.
    decoded_fields: Optional[Any] = None


class FlowFilter(BaseModel):
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    protocol: Optional[str] = None
    dst_port: Optional[int] = None
    session_id: Optional[int] = None
    from_time: Optional[datetime] = None
    to_time: Optional[datetime] = None
    min_bytes: Optional[int] = None
    limit: int = 200
    offset: int = 0
