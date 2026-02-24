"""
User model
"""

from sqlalchemy import Column, Integer, String, DateTime, Boolean, Enum
from sqlalchemy.orm import relationship
from datetime import datetime
from app.utils.database import Base


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(80), unique=True, index=True, nullable=False)
    email = Column(String(120), unique=True, index=True, nullable=False)
    name = Column(String(100), nullable=False)
    password_hash = Column(String(255), nullable=True)

    # roles
    role = Column(
        Enum(
            "ADMINISTRATOR",
            "USER",
            name="user_roles",
        ),
        default="USER",
        nullable=False,
    )

    # account status
    is_active = Column(Boolean, default=True, nullable=False)
    is_activated = Column(Boolean, default=False, nullable=False)
    one_time_password = Column(String(255), nullable=True)

    # times
    created_at = Column(DateTime, default=datetime.utcnow)
    last_login = Column(DateTime, nullable=True)

    # Relationships
    clearances = relationship("UserClearance", foreign_keys="UserClearance.user_id", back_populates="user")
    key_pairs = relationship("UserKeyPair", back_populates="user")
