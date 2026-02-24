"""
Audit log models implementing a hash chain with auditor validations.
"""

from sqlalchemy import Column, Integer, String, DateTime, Text, ForeignKey
from sqlalchemy.orm import relationship
from datetime import datetime
from app.utils.database import Base


class AuditLog(Base):
    """Hash-chain audit log entry."""
    __tablename__ = "audit_log"

    id = Column(Integer, primary_key=True, index=True)
    actor_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    event_type = Column(String(64), nullable=False)
    action = Column(String(255), nullable=False)
    details = Column(Text, nullable=True)  # JSON-encoded event context
    prev_hash = Column(String(128), nullable=True)
    entry_hash = Column(String(128), nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)

    validations = relationship("AuditValidation", back_populates="log_entry")


class AuditValidation(Base):
    """Verification object supplied by an Auditor for a specific log entry."""
    __tablename__ = "audit_validations"

    id = Column(Integer, primary_key=True, index=True)
    audit_log_id = Column(Integer, ForeignKey("audit_log.id"), nullable=False)
    auditor_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    prev_entry_hash = Column(String(128), nullable=False)
    signature = Column(Text, nullable=False)
    document = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    log_entry = relationship("AuditLog", back_populates="validations")
