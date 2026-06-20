from sqlalchemy import Column, Integer, String, DateTime, Enum, Text, ForeignKey, Table
from sqlalchemy.orm import relationship
from datetime import datetime, timezone
import enum
from app.database import Base


class CaseStatus(str, enum.Enum):
    open = "open"
    active = "active"
    pending_review = "pending_review"
    closed = "closed"
    archived = "archived"


class CasePriority(str, enum.Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"


# Many-to-many: cases <-> capture sessions
case_sessions = Table(
    "case_sessions",
    Base.metadata,
    Column("case_id", Integer, ForeignKey("cases.id")),
    Column("session_id", Integer, ForeignKey("capture_sessions.id")),
)


class Case(Base):
    __tablename__ = "cases"

    id = Column(Integer, primary_key=True, index=True)
    case_number = Column(String(64), unique=True, index=True)  # e.g. CCB-2024-001234
    title = Column(String(256), nullable=False)
    description = Column(Text)
    incident_type = Column(String(128))
    status = Column(Enum(CaseStatus), default=CaseStatus.open, index=True)
    priority = Column(Enum(CasePriority), default=CasePriority.medium)

    # Cybercrime Branch case linking
    fir_number = Column(String(64))         # First Information Report number
    complainant_name = Column(String(256))
    complainant_contact = Column(String(128))
    jurisdiction = Column(String(128))
    suspect_info = Column(Text)

    assigned_to_id = Column(Integer, ForeignKey("users.id"))
    created_by_id = Column(Integer, ForeignKey("users.id"))

    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    updated_at = Column(DateTime(timezone=True), onupdate=lambda: datetime.now(timezone.utc))
    closed_at = Column(DateTime(timezone=True))

    assigned_to = relationship("User", back_populates="cases", foreign_keys=[assigned_to_id])
    alerts = relationship("Alert", back_populates="case")
    evidence_items = relationship("Evidence", back_populates="case")
    notes = relationship("CaseNote", back_populates="case", cascade="all, delete-orphan")
    sessions = relationship("CaptureSession", secondary=case_sessions)


class CaseNote(Base):
    __tablename__ = "case_notes"

    id = Column(Integer, primary_key=True, index=True)
    case_id = Column(Integer, ForeignKey("cases.id"), index=True)
    author_id = Column(Integer, ForeignKey("users.id"))
    content = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

    case = relationship("Case", back_populates="notes")
    author = relationship("User")
