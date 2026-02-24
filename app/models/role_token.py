"""
Role token model for signed, time-limited role assignments with revocation.
"""

from sqlalchemy import Column, Integer, String, DateTime, Boolean, Enum, ForeignKey, Text
from sqlalchemy.orm import relationship
from datetime import datetime
from app.utils.database import Base


class RoleToken(Base):
    """Signed, time-limited role assignment object."""
    __tablename__ = "role_tokens"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    role = Column(
        Enum('ADMINISTRATOR', 'SECURITY_OFFICER', 'TRUSTED_OFFICER', 'USER', 'AUDITOR', name='role_token_roles'),
        nullable=False,
    )
    issued_by = Column(Integer, ForeignKey("users.id"), nullable=False)
    issued_at = Column(DateTime, default=datetime.utcnow)
    expires_at = Column(DateTime, nullable=False)
    token_signature = Column(Text, nullable=False)
    justification = Column(Text, nullable=True)
    is_active = Column(Boolean, default=True)

    user = relationship("User", foreign_keys=[user_id])
    issuer = relationship("User", foreign_keys=[issued_by])
    revocations = relationship("RoleRevocation", back_populates="role_token")


class RoleRevocation(Base):
    """Revocation object for a role token."""
    __tablename__ = "role_revocations"

    id = Column(Integer, primary_key=True, index=True)
    role_token_id = Column(Integer, ForeignKey("role_tokens.id"), nullable=False)
    revoked_by = Column(Integer, ForeignKey("users.id"), nullable=False)
    reason = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    role_token = relationship("RoleToken", back_populates="revocations")
