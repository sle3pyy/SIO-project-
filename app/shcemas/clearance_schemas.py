"""
User clearance-related Pydantic schemas
"""

from datetime import datetime
from typing import List, Optional

from pydantic import BaseModel, ConfigDict, Field


class ClearanceIssueRequest(BaseModel):
    """Request payload for issuing a clearance via the API."""
    clearance_level: str  # 'UNCLASSIFIED', 'CONFIDENTIAL', 'SECRET', 'TOP_SECRET'
    authorized_departments: List[int] = Field(default_factory=list)
    expires_at: Optional[datetime] = None
    justification: Optional[str] = None


class ClearanceCreate(BaseModel):
    user_id: int
    clearance_level: str  # 'UNCLASSIFIED', 'CONFIDENTIAL', 'SECRET', 'TOP_SECRET'
    authorized_departments: List[int]  # List of department IDs
    expires_at: datetime
    justification: str | None = None


class ClearanceResponse(BaseModel):
    id: int
    user_id: int
    clearance_level: str
    authorized_departments: List[int]
    token_signature: str
    issued_by: int
    issued_at: datetime
    expires_at: datetime
    is_active: bool
    justification: str | None
    
    model_config = ConfigDict(from_attributes=True)


class UserWithClearance(BaseModel):
    """User information with their current clearance"""
    id: int
    username: str
    email: str
    name: str
    role: str
    is_active: bool
    current_clearance: ClearanceResponse | None
    
    model_config = ConfigDict(from_attributes=True)
