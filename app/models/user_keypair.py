"""
User key pair model for RSA-4096 encryption keys
"""

from sqlalchemy import Column, Integer, String, DateTime, Boolean, ForeignKey, Text
from sqlalchemy.orm import relationship
from datetime import datetime
from app.utils.database import Base


class UserKeyPair(Base):
    """RSA-4096 key pairs for user encryption"""
    __tablename__ = "user_key_pairs"
    
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey('users.id'), nullable=False)
    
    # Public Key (stored in clear for other users to encrypt files)
    public_key_pem = Column(Text, nullable=False)
    
    # Private Key (encrypted with user's password/PIN using PBKDF2)
    encrypted_private_key = Column(Text, nullable=False)
    key_salt = Column(String(32), nullable=False)  # Salt for key derivation
    
    # Key metadata
    key_algorithm = Column(String(20), default='RSA-4096', nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    is_active = Column(Boolean, default=True)
    expires_at = Column(DateTime, nullable=True)  # Optional key expiration
    
    # Key usage tracking
    last_used_at = Column(DateTime, nullable=True)
    usage_count = Column(Integer, default=0)
    
    # Relationships
    user = relationship("User", back_populates="key_pairs")
