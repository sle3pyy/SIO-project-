"""
File transfer model storing encrypted file metadata with MLS labels.
"""

from datetime import datetime
import json

from sqlalchemy import Boolean, Column, DateTime, Enum, ForeignKey, Integer, String, Text
from sqlalchemy.orm import relationship

from app.utils.database import Base


class FileTransfer(Base):
    """Encrypted file transfer with MLS classification and sharing metadata."""

    __tablename__ = "file_transfers"

    id = Column(Integer, primary_key=True, index=True)
    uploader_id = Column(Integer, ForeignKey("users.id"), nullable=False)

    # File metadata
    filename = Column(String(255), nullable=False)
    storage_path = Column(String(255), nullable=False)  # Server-side path to encrypted blob
    file_size = Column(Integer, nullable=True)  # Size in bytes
    integrity_hash = Column(String(128), nullable=True)  # Optional client-provided checksum

    # MLS classification
    classification_level = Column(
        Enum("UNCLASSIFIED", "CONFIDENTIAL", "SECRET", "TOP_SECRET", name="security_levels"),
        nullable=False,
    )
    departments = Column(Text, nullable=True)  # JSON array of department IDs

    # Sharing controls
    is_public = Column(Boolean, default=False, nullable=False)
    share_token = Column(String(64), unique=True, nullable=False)  # Non-guessable link token
    encrypted_file_keys = Column(Text, nullable=True)  # JSON map of user_id -> encrypted key

    # Lifecycle tracking
    expires_at = Column(DateTime, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    last_accessed_at = Column(DateTime, nullable=True)
    download_count = Column(Integer, default=0)

    uploader = relationship("User", foreign_keys=[uploader_id])

    def get_departments(self) -> list[int]:
        """Decode department labels from JSON storage."""
        if not self.departments:
            return []
        try:
            return json.loads(self.departments)
        except ValueError:
            return []

    def set_departments(self, department_ids: list[int]) -> None:
        """Persist department labels as a JSON array string."""
        self.departments = json.dumps(department_ids or [])

    def get_recipient_keys(self) -> dict[int, str]:
        """Return mapping of recipient user IDs to encrypted file keys."""
        if not self.encrypted_file_keys:
            return {}
        try:
            data = json.loads(self.encrypted_file_keys)
            return {int(k): v for k, v in data.items()} if isinstance(data, dict) else {}
        except ValueError:
            return {}

    def set_recipient_keys(self, recipient_keys: dict[int, str]) -> None:
        """Persist encrypted keys per recipient as JSON."""
        self.encrypted_file_keys = json.dumps(recipient_keys or {})
