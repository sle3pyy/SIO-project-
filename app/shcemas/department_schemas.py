"""
Department-related Pydantic schemas
"""

from datetime import datetime

from pydantic import BaseModel, ConfigDict


class DepartmentCreate(BaseModel):
    name: str
    description: str | None = None


class DepartmentResponse(BaseModel):
    id: int
    name: str
    description: str | None
    created_at: datetime
    created_by: int
    
    model_config = ConfigDict(from_attributes=True)
