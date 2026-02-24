"""
User clearance model for MLS (Multi-Level Security)
"""

from sqlalchemy import Column, Integer, String, DateTime, Boolean, Enum, Text, ForeignKey
from sqlalchemy.orm import relationship
from datetime import datetime
import json
from app.utils.database import Base


class UserClearance(Base):
    """Security clearance tokens for users issued by Security Officers"""
    __tablename__ = "user_clearances"
    
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey('users.id'), nullable=False)
    
    clearance_level = Column(
        Enum('UNCLASSIFIED', 'CONFIDENTIAL', 'SECRET', 'TOP_SECRET', name='security_levels'), 
        nullable=False
    )
    
    authorized_departments = Column(Text, nullable=True)  # JSON array like "[1, 2, 3]"
    
    # Token metadata (cryptographically signed by Security Officer)
    token_signature = Column(Text, nullable=False)  # Digital signature
    issued_by = Column(Integer, ForeignKey('users.id'), nullable=False)  # Security Officer ID
    issued_at = Column(DateTime, default=datetime.utcnow)
    expires_at = Column(DateTime, nullable=False)
    is_active = Column(Boolean, default=True)
    
    # Reason for clearance
    justification = Column(Text, nullable=True)  
    
    # Relationships
    user = relationship("User", foreign_keys=[user_id], back_populates="clearances")
    issuer = relationship("User", foreign_keys=[issued_by])
    revocations = relationship("ClearanceRevocation", back_populates="clearance")

    def get_authorized_departments(self):
        """Return the authorized departments list decoded from JSON."""
        if not self.authorized_departments:
            return []
        try:
            return json.loads(self.authorized_departments)
        except ValueError:
            return []

    def set_authorized_departments(self, departments):
        """Persist the authorized departments as a JSON array string."""
        self.authorized_departments = json.dumps(departments or [])


class ClearanceRevocation(Base):
    """Revocation object for clearance tokens with signed metadata."""
    __tablename__ = "clearance_revocations"

    id = Column(Integer, primary_key=True, index=True)
    clearance_id = Column(Integer, ForeignKey("user_clearances.id"), nullable=False)
    revoked_by = Column(Integer, ForeignKey("users.id"), nullable=False)
    reason = Column(Text, nullable=True)
    signature = Column(Text, nullable=False)
    revoked_at = Column(DateTime, default=datetime.utcnow)

    clearance = relationship("UserClearance", back_populates="revocations")
