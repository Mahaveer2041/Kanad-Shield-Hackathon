from pydantic import BaseModel
from typing import Optional, Any
from datetime import datetime
from app.models.alert import AlertSeverity, AlertStatus, AttackCategory, DetectionMethod


class AlertOut(BaseModel):
    id: int
    flow_id: Optional[int] = None
    session_id: Optional[int] = None
    session_name: Optional[str] = None
    case_id: Optional[int] = None
    title: str
    description: Optional[str] = None
    attack_category: AttackCategory
    severity: AlertSeverity
    status: AlertStatus
    detection_method: Optional[DetectionMethod] = None
    rule_id: Optional[str] = None
    rule_name: Optional[str] = None
    confidence: Optional[float] = None
    anomaly_score: Optional[float] = None
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: Optional[str] = None
    raw_evidence: Optional[Any] = None
    ioc_list: Optional[Any] = None
    mitre_technique: Optional[str] = None
    mitre_tactic: Optional[str] = None
    investigator_summary: Optional[str] = None
    recommended_action: Optional[str] = None
    detected_at: datetime
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    occurrence_count: int = 1
    analyst_notes: Optional[str] = None
    assigned_to: Optional[int] = None

    class Config:
        from_attributes = True


class AlertUpdate(BaseModel):
    status: Optional[AlertStatus] = None
    analyst_notes: Optional[str] = None
    assigned_to: Optional[int] = None
    case_id: Optional[int] = None
    is_false_positive: Optional[bool] = None


class AlertFilter(BaseModel):
    severity: Optional[AlertSeverity] = None
    status: Optional[AlertStatus] = None
    attack_category: Optional[AttackCategory] = None
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    session_id: Optional[int] = None
    case_id: Optional[int] = None
    from_time: Optional[datetime] = None
    to_time: Optional[datetime] = None
    limit: int = 100
    offset: int = 0
