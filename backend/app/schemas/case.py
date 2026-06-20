from pydantic import BaseModel
from typing import Optional, List
from datetime import datetime
from app.models.case import CaseStatus, CasePriority


class CaseCreate(BaseModel):
    title: str
    description: Optional[str] = None
    incident_type: Optional[str] = None
    priority: CasePriority = CasePriority.medium
    fir_number: Optional[str] = None
    complainant_name: Optional[str] = None
    complainant_contact: Optional[str] = None
    jurisdiction: Optional[str] = None
    suspect_info: Optional[str] = None
    assigned_to_id: Optional[int] = None


class CaseUpdate(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    status: Optional[CaseStatus] = None
    priority: Optional[CasePriority] = None
    assigned_to_id: Optional[int] = None
    fir_number: Optional[str] = None
    suspect_info: Optional[str] = None


class CaseNoteCreate(BaseModel):
    content: str


class CaseNoteOut(BaseModel):
    id: int
    case_id: int
    author_id: int
    content: str
    created_at: datetime

    class Config:
        from_attributes = True


class CaseOut(BaseModel):
    id: int
    case_number: str
    title: str
    description: Optional[str] = None
    incident_type: Optional[str] = None
    status: CaseStatus
    priority: CasePriority
    fir_number: Optional[str] = None
    complainant_name: Optional[str] = None
    jurisdiction: Optional[str] = None
    assigned_to_id: Optional[int] = None
    created_by_id: Optional[int] = None
    created_at: datetime
    updated_at: Optional[datetime] = None
    closed_at: Optional[datetime] = None
    alert_count: Optional[int] = 0
    evidence_count: Optional[int] = 0

    class Config:
        from_attributes = True
