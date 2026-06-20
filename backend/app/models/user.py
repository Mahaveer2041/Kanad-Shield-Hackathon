from sqlalchemy import Column, Integer, String, Boolean, DateTime, Enum
from sqlalchemy.orm import relationship
from datetime import datetime, timezone
import enum
from app.database import Base


class UserRole(str, enum.Enum):
    admin = "admin"
    analyst = "analyst"
    investigator = "investigator"
    viewer = "viewer"


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(64), unique=True, index=True, nullable=False)
    email = Column(String(128), unique=True, index=True, nullable=False)
    full_name = Column(String(128))
    badge_number = Column(String(32))
    department = Column(String(128))
    hashed_password = Column(String(256), nullable=False)
    role = Column(Enum(UserRole), default=UserRole.investigator, nullable=False)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    last_login = Column(DateTime(timezone=True))

    cases = relationship("Case", back_populates="assigned_to", foreign_keys="Case.assigned_to_id")
    audit_logs = relationship("AuditLog", back_populates="user")
