"""
Pydantic schemas for API request/response models
"""

from datetime import datetime

from pydantic import BaseModel, ConfigDict


class UserResponse(BaseModel):
    id: int
    username: str
    email: str
    name: str
    role: str
    is_active: bool
    is_activated: bool
    created_at: datetime
    
    model_config = ConfigDict(from_attributes=True)


class DepartmentResponse(BaseModel):
    id: int
    name: str
    description: str | None
    created_at: datetime
    created_by: int
    
    model_config = ConfigDict(from_attributes=True)


class LoginRequest(BaseModel):
    email: str
    password: str


class ActivateRequest(BaseModel):
    username: str
    one_time_password: str
