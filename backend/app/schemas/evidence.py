from pydantic import BaseModel
from typing import Optional, List
from datetime import datetime
from app.models.evidence import EvidenceType


class EvidenceCreate(BaseModel):
    case_id: int
    alert_id: Optional[int] = None
    flow_id: Optional[int] = None
    evidence_type: EvidenceType
    title: str
    description: Optional[str] = None
    collection_method: Optional[str] = None
    collection_notes: Optional[str] = None
    source_device: Optional[str] = None
    source_ip: Optional[str] = None
    network_interface: Optional[str] = None


class EvidenceOut(BaseModel):
    id: int
    case_id: int
    alert_id: Optional[int] = None
    flow_id: Optional[int] = None
    evidence_number: str
    evidence_type: EvidenceType
    title: str
    description: Optional[str] = None
    filename: Optional[str] = None
    file_size_bytes: Optional[int] = None
    sha256_hash: str
    md5_hash: Optional[str] = None
    hash_verified: bool
    last_verified_at: Optional[datetime] = None
    collected_by_id: Optional[int] = None
    collected_at: datetime
    collection_method: Optional[str] = None
    source_device: Optional[str] = None
    source_ip: Optional[str] = None
    is_sealed: bool
    sealed_at: Optional[datetime] = None

    class Config:
        from_attributes = True


class CustodyLogOut(BaseModel):
    id: int
    evidence_id: int
    user_id: Optional[int] = None
    action: str
    action_detail: Optional[str] = None
    ip_address: Optional[str] = None
    timestamp: datetime

    class Config:
        from_attributes = True
