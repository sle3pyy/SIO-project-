"""
KeyPair-related Pydantic schemas
"""

from datetime import datetime
from typing import Annotated, Optional

from pydantic import BaseModel, ConfigDict, StringConstraints


class KeyPairGenerate(BaseModel):
    password: str
    key_size: Optional[int] = 4096


class KeyPairResponse(BaseModel):
    id: int
    user_id: int
    key_algorithm: str
    created_at: datetime
    is_active: bool
    expires_at: Optional[datetime]
    last_used_at: Optional[datetime]
    usage_count: int
    
    model_config = ConfigDict(from_attributes=True)


class PublicKeyResponse(BaseModel):
    user_id: int
    public_key_pem: str
    key_algorithm: str
    created_at: datetime


class EncryptedPrivateKeyResponse(BaseModel):
    encrypted_private_key: str
    salt: str


class EncryptDataRequest(BaseModel):
    target_user_id: int
    data: str  # Base64 encoded data to encrypt


class DecryptDataRequest(BaseModel):
    encrypted_data: str  # Base64 encoded encrypted data
    password: str  # User's password to decrypt private key


class EncryptDataResponse(BaseModel):
    encrypted_data: str  # Base64 encoded encrypted data


class DecryptDataResponse(BaseModel):
    decrypted_data: str  # Base64 encoded decrypted data


class PrivateKeyVaultUpdate(BaseModel):
    """Payload to upload/update an encrypted private key vault."""
    encrypted_private_key: Annotated[str, StringConstraints(min_length=1)]
    key_salt: Annotated[str, StringConstraints(min_length=1)]
    public_key_pem: Annotated[str, StringConstraints(min_length=1)]
