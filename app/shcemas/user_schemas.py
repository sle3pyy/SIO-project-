"""
User management Pydantic schemas
"""

from datetime import datetime
from enum import Enum
from typing import Optional, List

from pydantic import BaseModel, ConfigDict, EmailStr

class UserRole(str, Enum):
    ADMINISTRATOR = "ADMINISTRATOR"
    SECURITY_OFFICER = "SECURITY_OFFICER"
    TRUSTED_OFFICER = "TRUSTED_OFFICER"
    USER = "USER"
    AUDITOR = "AUDITOR"

class UserCreate(BaseModel):
    username: str
    email: EmailStr
    name: str
    role: UserRole = UserRole.USER

class UserUpdate(BaseModel):
    username: Optional[str] = None
    email: Optional[EmailStr] = None
    name: Optional[str] = None
    role: Optional[UserRole] = None
    is_active: Optional[bool] = None

class UserRoleUpdate(BaseModel):
    role: UserRole
    expires_at: Optional[datetime] = None
    justification: Optional[str] = None

class UserResponse(BaseModel):
    id: int
    username: str
    email: str
    name: str
    role: str
    is_active: bool
    is_activated: bool
    created_at: datetime
    last_login: Optional[datetime]
    
    model_config = ConfigDict(from_attributes=True)

class UserWithPermissions(BaseModel):
    id: int
    username: str
    email: str
    name: str
    role: str
    is_active: bool
    is_activated: bool
    created_at: datetime
    last_login: Optional[datetime]
    permissions: dict
    current_clearance: Optional[dict]
    
    model_config = ConfigDict(from_attributes=True)

class UserList(BaseModel):
    users: List[UserResponse]
    total: int
    page: int
    page_size: int

class UserCreateResponse(BaseModel):
    user: UserResponse
    one_time_password: str
    message: str
    role_token: Optional[dict] = None


class UserSelfUpdate(BaseModel):
    """Payload for self-service profile updates."""
    name: Optional[str] = None
    email: Optional[EmailStr] = None
    password: Optional[str] = None
    password_hash: Optional[str] = None
