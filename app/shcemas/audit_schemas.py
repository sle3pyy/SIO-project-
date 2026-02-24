"""
Pydantic schemas for audit log operations.
"""

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, ConfigDict


class AuditValidationRequest(BaseModel):
    log_entry_id: int
    signature: str
    document: Optional[str] = None


class AuditValidationResponse(BaseModel):
    id: int
    auditor_id: int
    prev_entry_hash: str
    signature: str
    document: Optional[str] = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)
