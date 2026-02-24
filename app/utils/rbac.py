"""
RBAC utilities and FastAPI dependencies for role enforcement.
"""

from fastapi import Depends, Header, HTTPException, status
from sqlalchemy.orm import Session
from app.utils.database import get_db
from app.models.user import User
from app.utils.security import decode_access_token
from app.utils.roles import get_effective_role
from app.services.role_service import RoleService
from app.services.clearance_service import ClearanceService


def get_current_user(
    db: Session = Depends(get_db),
    authorization: str | None = Header(default=None, alias="Authorization"),
    role_token: str | None = Header(default=None, alias="X-Role-Token"),
    clearance_token: str | None = Header(default=None, alias="X-Clearance-Token"),
):
    """
    Retrieve the current user based on a Bearer JWT access token and optional role/clearance tokens.
    """
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid Authorization header"
        )

    token = authorization.split(" ", 1)[1]
    try:
        payload = decode_access_token(token)
        user_id = payload.get("sub")
        jwt_role_tokens = payload.get("role_tokens") or []
        jwt_clearance_tokens = payload.get("clearance_tokens") or []
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token"
        )

    if user_id is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token missing subject"
        )

    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found"
        )

    if not user.is_active or not user.is_activated:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User is not active or not yet activated"
        )

    role_service = RoleService(db)
    clearance_service = ClearanceService(db)

    # Apply role token per request; administrator remains immutable. Base column only holds bootstrap admin.
    effective_role = get_effective_role(user)
    active_role_token = None

    # Prefer header role token; otherwise default to first role token from JWT list, else first active token in DB
    role_payload = role_token

    if role_payload:
        token = role_service.validate_role_token(role_payload, user.id)
        if not token:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Invalid or expired role token",
            )
        active_role_token = token
        effective_role = token.role
    else:
        if jwt_role_tokens:
            token = role_service.validate_role_token(jwt_role_tokens[0], user.id)
            if token:
                active_role_token = token
                effective_role = token.role
        if active_role_token is None:
            active_tokens = role_service.get_active_role_tokens(user.id)
            if active_tokens:
                active_role_token = active_tokens[0]
                effective_role = active_role_token.role

    # Track effective role in-memory; do not persist token roles into the column
    setattr(user, "effective_role", effective_role)
    setattr(user, "active_role_token", active_role_token)
    user.current_role_token_id = active_role_token.id if active_role_token else None

    # Apply clearance token per request; invalid/expired tokens only block when explicitly provided.
    active_clearance = None
    clearance_payload = None
    if clearance_token:
        clearance_payload = clearance_token
    elif jwt_clearance_tokens:
        clearance_payload = jwt_clearance_tokens[0]

    if clearance_payload:
        token = clearance_service.validate_clearance_token_payload(clearance_payload, user.id)
        if not token:
            # If caller explicitly provided a clearance header, reject; otherwise ignore stale JWT payload
            if clearance_token:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Invalid or expired clearance token",
                )
        else:
            active_clearance = token
    # else: no clearance token -> treated as no clearance; MLS checks will enforce later

    user.current_clearance = active_clearance
    user.current_clearance_token_id = active_clearance.id if active_clearance else None

    return user


def require_roles(*roles: str):
    """
    Dependency factory enforcing that the current user has one of the provided roles.
    """

    def role_checker(current_user: User = Depends(get_current_user)):
        role_value = get_effective_role(current_user) or getattr(current_user, "effective_role", None)
        if role_value not in roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Insufficient role. Required: {', '.join(roles)}"
            )
        return current_user

    return role_checker


def require_self_or_roles(*roles: str):
    """
    Dependency factory that allows the current user when acting on themselves
    or when they have any of the provided roles.
    """

    def checker(
        userId: int | None = None,
        target_user_id: int | None = None,
        current_user: User = Depends(get_current_user)
    ):
        target = target_user_id if target_user_id is not None else userId
        if target is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Target user id is required for this operation"
            )

        if current_user.id == target:
            return current_user

        role_value = get_effective_role(current_user) or getattr(current_user, "effective_role", None)
        if role_value not in roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions for this operation"
            )
        return current_user

    return checker
