"""
File transfer-related Pydantic schemas.
"""

from datetime import datetime
from enum import Enum
from typing import Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field


class SecurityLevel(str, Enum):
    UNCLASSIFIED = "UNCLASSIFIED"
    CONFIDENTIAL = "CONFIDENTIAL"
    SECRET = "SECRET"
    TOP_SECRET = "TOP_SECRET"


class RecipientKey(BaseModel):
    user_id: int
    encrypted_key: str


class FileTransferCreate(BaseModel):
    filename: str
    file_size: Optional[int] = None
    classification_level: SecurityLevel
    departments: List[int] = Field(default_factory=list)
    is_public: bool = False
    encrypted_file_keys: Optional[Dict[int, str]] = None
    expires_at: datetime
    integrity_hash: Optional[str] = None


class FileTransferResponse(BaseModel):
    id: int
    uploader_id: int
    filename: str
    file_size: Optional[int]
    classification_level: SecurityLevel
    departments: List[int]
    is_public: bool
    share_token: str
    encrypted_file_keys: Optional[Dict[int, str]]
    expires_at: datetime
    created_at: datetime
    last_accessed_at: Optional[datetime]
    download_count: int
    integrity_hash: Optional[str]

    model_config = ConfigDict(from_attributes=True)
