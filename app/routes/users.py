"""
User management routes following SecureShare project guidelines
"""

from fastapi import APIRouter, HTTPException, Depends, status, Query
from sqlalchemy.orm import Session
from typing import Optional, List
from app.utils.database import get_db
from app.services.user_service import UserService
from app.services.clearance_service import ClearanceService
from app.services.keypair_service import KeyPairService
from app.services.role_service import RoleService
from app.services.audit_service import AuditService
from app.utils.rbac import get_current_user, require_roles, require_self_or_roles
from app.utils.roles import get_effective_role
from app.shcemas.user_schemas import (
    UserCreate,
    UserRoleUpdate,
    UserResponse,
    UserWithPermissions,
    UserCreateResponse,
    UserSelfUpdate,
)
from app.shcemas.clearance_schemas import ClearanceIssueRequest
from app.shcemas.keypair_schemas import PrivateKeyVaultUpdate

router = APIRouter(prefix="/api", tags=["user-management"])


@router.post("/users", response_model=UserCreateResponse)
async def create_user(
    user_data: UserCreate,
    db: Session = Depends(get_db),
    current_user=Depends(require_roles("ADMINISTRATOR"))
):
    """Creates a new user to the system. This sets the username and a one time use password. (Administrator only)"""
    try:
        service = UserService(db)
        audit = AuditService(db)
        role_service = RoleService(db)

        # Create user
        user, otp = service.create_user(
            username=user_data.username,
            email=user_data.email,
            name=user_data.name,
            role=user_data.role.value,
            created_by=current_user.id,
            creator_role=get_effective_role(current_user),
        )

        issued_role_token = role_service.issue_role_token(
            user_id=user.id,
            role=user_data.role.value,
            issued_by=current_user.id,
            expires_at=None,
            justification="Initial role assignment",
            issuer_role=get_effective_role(current_user),
        )
        serialized_role_token = role_service.serialize_role_token(issued_role_token) if issued_role_token else None

        # Audit privileged action
        audit.append_event(
            event_type="USER_MANAGEMENT",
            action="CREATE_USER",
            actor_id=current_user.id,
            details={
                "target_user_id": user.id,
                "username": user.username,
                "role": user_data.role.value,
                "role_token_id": issued_role_token.id if issued_role_token else None,
            }
        )

        return UserCreateResponse(
            user=UserResponse.from_orm(user),
            one_time_password=otp,
            role_token=serialized_role_token,
            message=f"User '{user.username}' created successfully"
        )
        
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e)
        )


@router.put("/users/{userId}/role/revoke/{tokenId}")
async def revoke_user_role_token(
    userId: int,
    tokenId: int,
    db: Session = Depends(get_db),
    current_user=Depends(require_roles("SECURITY_OFFICER", "ADMINISTRATOR"))
):
    """Revokes a role token, creating a revocation object. (Security Officer, Administrator)"""
    role_service = RoleService(db)
    audit = AuditService(db)
    try:
        effective_role = get_effective_role(current_user)
        success = role_service.revoke_role_token(
            token_id=tokenId,
            revoked_by=current_user.id,
            reason="Revoked via API",
            revoker_role=effective_role,
        )
        if not success:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Role token not found or already inactive"
            )
        audit.append_event(
            event_type="USER_MANAGEMENT",
            action="REVOKE_ROLE_TOKEN",
            actor_id=current_user.id,
            details={"target_user_id": userId, "role_token_id": tokenId}
        )
        return {"message": "Role token revoked successfully"}
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e)
        )


@router.get("/users")
async def list_users(
    db: Session = Depends(get_db),
    current_user=Depends(require_roles("ADMINISTRATOR", "SECURITY_OFFICER"))
):
    """Retrieves all users in the system. (Administrator, Security Officer)"""
    try:
        service = UserService(db)
        role_service = RoleService(db)
        audit = AuditService(db)

        users = service.list_users(include_inactive=True)
        audit.append_event(
            event_type="USER_MANAGEMENT",
            action="LIST_USERS",
            actor_id=current_user.id,
            details={"returned_count": len(users)}
        )
        enriched = []
        for user in users:
            active_role = role_service.get_active_role_token(user.id) or role_service.get_latest_role_token(user.id)
            payload = UserResponse.from_orm(user).model_dump()
            payload["active_role_token"] = (
                role_service.serialize_role_token(active_role) if active_role else None
            )
            payload["current_role"] = active_role.role if active_role else ("ADMINISTRATOR" if user.role == "ADMINISTRATOR" else None)
            enriched.append(payload)

        return enriched

    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal server error"
        )


@router.delete("/users/{userId}")
async def remove_user(
    userId: int,
    db: Session = Depends(get_db),
    current_user=Depends(require_roles("ADMINISTRATOR"))
):
    """Removes a user from the system. (Administrator only)"""
    try:
        service = UserService(db)
        audit = AuditService(db)

        # Permanently delete user
        success = service.delete_user(
            user_id=userId,
            deleted_by=current_user.id,
            deleter_role=get_effective_role(current_user),
        )

        if not success:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="User not found"
            )

        audit.append_event(
            event_type="USER_MANAGEMENT",
            action="DELETE_USER",
            actor_id=current_user.id,
            details={"target_user_id": userId}
        )

        return {"message": "User removed successfully"}

    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e)
        )


@router.put("/users/{userId}/role")
async def update_user_role(
    userId: int,
    role_data: UserRoleUpdate,
    db: Session = Depends(get_db),
    current_user=Depends(require_roles("SECURITY_OFFICER", "ADMINISTRATOR"))
):
    """Updates a user's role (e.g., promote to Trusted Officer). The adequate objects are added to the user account, signed with the caller private key. (Security Officer, Administrator)"""
    try:
        service = UserService(db)
        audit = AuditService(db)

        # Update role using presented token role
        user, token = service.update_user_role(
            user_id=userId,
            new_role=role_data.role.value,
            updated_by=current_user.id,
            expires_at=role_data.expires_at,
            justification=role_data.justification,
            updater_role=get_effective_role(current_user),
        )

        audit.append_event(
            event_type="USER_MANAGEMENT",
            action="UPDATE_USER_ROLE",
            actor_id=current_user.id,
            details={
                "target_user_id": userId,
                "new_role": role_data.role.value,
            }
        )

        user_response = UserResponse.from_orm(user)
        return {
            **user_response.dict(),
            "role_token": RoleService(db).serialize_role_token(token) if token else None,
        }

    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e)
        )


@router.get("/users/{userId}/clearance")
async def get_user_clearance(
    userId: int,
    tokenId: Optional[int] = Query(default=None),
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user)
):
    """Gets the clearance tokens for the specified user, containing their assigned clearance, departments, and integrity levels. (Authenticated User)"""
    try:
        service = UserService(db)
        clearance_service = ClearanceService(db)
        audit = AuditService(db)
        is_self = current_user.id == userId
        # Only Security Officer can read others; users can read their own
        if not is_self and get_effective_role(current_user) != "SECURITY_OFFICER":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions to view another user's clearance"
            )

        # Return a specific token when requested, otherwise return all active clearances
        if tokenId is not None:
            clearance = clearance_service.get_clearance_by_id(userId, tokenId)
            if not clearance:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="No active clearance found for user"
                )
            payload = clearance_service.serialize_clearance_token(clearance)
            audit.append_event(
                event_type="CLEARANCE",
                action="GET_USER_CLEARANCE",
                actor_id=current_user.id,
                details={
                    "target_user_id": userId,
                    "clearance_id": clearance.id
                }
            )
            return payload

        clearances = clearance_service.get_all_active_clearances(userId)
        if not clearances:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="No active clearance found for user"
            )
        audit.append_event(
            event_type="CLEARANCE",
            action="GET_USER_CLEARANCE",
            actor_id=current_user.id,
            details={
                "target_user_id": userId,
                "clearance_ids": [c.id for c in clearances],
            }
        )
        return [clearance_service.serialize_clearance_token(c) for c in clearances]
        
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal server error"
        )


@router.put("/users/{userId}/clearance")
async def issue_user_clearance(
    userId: int,
    clearance_data: ClearanceIssueRequest,
    db: Session = Depends(get_db),
    current_user=Depends(require_roles("SECURITY_OFFICER"))
):
    """Adds a clearance token for the specified user, containing their assigned clearance, departments, and integrity levels. (Security Officer only)"""
    try:
        service = UserService(db)
        clearance_service = ClearanceService(db)
        audit = AuditService(db)

        # Issue clearance
        from datetime import datetime, timedelta

        expires_at = clearance_data.expires_at or (datetime.utcnow() + timedelta(days=30))
        clearance = clearance_service.create_clearance(
            user_id=userId,
            clearance_level=clearance_data.clearance_level,
            authorized_departments=clearance_data.authorized_departments or [],
            expires_at=expires_at,
            issued_by=current_user.id,
            justification=clearance_data.justification,
            issuer_role=get_effective_role(current_user),
        )

        audit.append_event(
            event_type="CLEARANCE",
            action="ISSUE_CLEARANCE",
            actor_id=current_user.id,
            details={
                "target_user_id": userId,
                "clearance_id": clearance.id,
                "clearance_level": clearance.clearance_level
            }
        )

        return {
            "message": "Clearance issued successfully",
            "clearance_id": clearance.id,
            "user_id": userId,
            "clearance_level": clearance.clearance_level,
            "expires_at": clearance.expires_at.isoformat()
        }

    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e)
        )


@router.put("/users/{userId}/revoke/{tokenId}")
async def revoke_user_clearance(
    userId: int,
    tokenId: int,
    db: Session = Depends(get_db),
    current_user=Depends(require_roles("SECURITY_OFFICER"))
):
    """Adds a revocation token for the specified user. (Security Officer only)"""
    try:
        clearance_service = ClearanceService(db)

        # Revoke clearance
        success = clearance_service.revoke_clearance(
            clearance_id=tokenId,
            revoked_by=current_user.id,
            reason="Revoked via API",
            revoker_role=get_effective_role(current_user),
        )

        if not success:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Clearance token not found"
            )

        return {"message": "Clearance revoked successfully"}

    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e)
        )


@router.get("/users/{userId}/key")
async def get_user_public_key(
    userId: int,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user)
):
    """Retrieves a user's public key for encryption. (Authenticated User)"""
    try:
        service = UserService(db)

        # Get target user
        target_user = service.get_user_by_id(userId)
        if not target_user:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="User not found"
            )

        # Get user's public key from key pairs
        keypair_service = KeyPairService(db)

        public_key = keypair_service.get_user_public_key(userId)
        if not public_key:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="User has no public key available"
            )

        return {
            "user_id": userId,
            "username": target_user.username,
            "public_key": public_key
        }

    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal server error"
        )


@router.get("/users/keys")
async def get_all_public_keys(
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    """Retrieve all active users' public keys (Authenticated User)."""
    try:
        keypair_service = KeyPairService(db)
        return keypair_service.get_all_public_keys()
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal server error"
        )


@router.put("/users/me/vault")
async def upload_private_key_vault(
    vault_data: PrivateKeyVaultUpdate,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user)
):
    """Uploads or updates the current user's password-encrypted private key blob. (Authenticated User)"""
    try:
        service = UserService(db)

        # Store encrypted private key
        keypair_service = KeyPairService(db)

        success = keypair_service.store_encrypted_private_key(
            user_id=current_user.id,
            encrypted_private_key=vault_data.encrypted_private_key,
            key_salt=vault_data.key_salt,
            public_key_pem=vault_data.public_key_pem,
        )

        if not success:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Failed to store private key vault"
            )

        return {"message": "Private key vault updated successfully"}

    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal server error"
        )


@router.get("/users/me/vault")
async def get_private_key_vault(
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user)
):
    """Retrieves the current user's password-encrypted private key blob. (Authenticated User)"""
    try:
        service = UserService(db)

        # Get encrypted private key vault
        keypair_service = KeyPairService(db)

        vault_data = keypair_service.get_encrypted_private_key(current_user.id)
        if not vault_data:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Private key vault not found"
            )

        return {
            "encrypted_private_key": vault_data["encrypted_private_key"],
            "key_salt": vault_data["key_salt"],
            "created_at": vault_data.get("created_at")
        }

    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal server error"
        )


@router.get("/user/me/info", response_model=UserWithPermissions)
async def get_current_user_info(
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user)
):
    """Get current user information. (Authenticated User)"""
    try:
        service = UserService(db)

        # Get user permissions and clearance from token-context only
        permissions = service.get_user_permissions(current_user.id)
        clearance = getattr(current_user, "current_clearance", None)

        clearance_data = None
        if clearance:
            clearance_data = {
                "id": clearance.id,
                "clearance_level": clearance.clearance_level,
                "authorized_departments": clearance.get_authorized_departments(),
                "expires_at": clearance.expires_at.isoformat(),
                "issued_by": clearance.issued_by
            }
        
        return UserWithPermissions(
            id=current_user.id,
            username=current_user.username,
            email=current_user.email,
            name=current_user.name,
            role=get_effective_role(current_user),
            is_active=current_user.is_active,
            is_activated=current_user.is_activated,
            created_at=current_user.created_at,
            last_login=current_user.last_login,
            permissions=permissions,
            current_clearance=clearance_data
        )

    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal server error"
        )


@router.post("/user/me/info")
async def update_current_user_info(
    user_data: UserSelfUpdate,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user)
):
    """Updates existing information, such as the password. (Authenticated User)"""
    try:
        service = UserService(db)

        # Update user information
        if user_data.name is not None:
            current_user.name = user_data.name
        if user_data.email is not None:
            current_user.email = user_data.email
        # Accept either raw password or a precomputed hash; hash raw input server-side.
        if user_data.password is not None:
            current_user.password_hash = service._hash_password(user_data.password)
        elif user_data.password_hash is not None:
            current_user.password_hash = user_data.password_hash
        
        db.commit()
        db.refresh(current_user)
        
        return {"message": "User information updated successfully"}

    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal server error"
        )
