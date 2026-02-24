"""
Authentication routes
"""

from fastapi import APIRouter, HTTPException, Depends, status
from sqlalchemy.orm import Session

from app.services.audit_service import AuditService
from app.services.clearance_service import ClearanceService
from app.services.role_service import RoleService
from app.services.user_service import UserService
from app.shcemas.auth_schemas import ActivateRequest, LoginRequest
from app.utils.database import get_db
from app.utils.rbac import get_current_user
from app.utils.security import create_access_token
from datetime import datetime

router = APIRouter(prefix="/api/auth", tags=["authentication"])


@router.post("/login")
async def login(request: LoginRequest, db: Session = Depends(get_db)):
    """Authenticates a user and returns a token/session"""
    service = UserService(db)
    audit = AuditService(db)
    user = service.get_user_by_email(request.email)
    
    if not user:
        audit.append_event(
            event_type="AUTH",
            action="LOGIN_FAILURE",
            actor_id=None,
            details={"email": request.email, "reason": "not_found"},
        )
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )
    
    if not user.is_activated:
        audit.append_event(
            event_type="AUTH",
            action="LOGIN_FAILURE",
            actor_id=user.id,
            details={"email": request.email, "reason": "not_activated"},
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is not activated"
        )

    # Verify password
    if not service.verify_password(user, request.password):
        audit.append_event(
            event_type="AUTH",
            action="LOGIN_FAILURE",
            actor_id=user.id,
            details={"email": request.email, "reason": "invalid_credentials"},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials"
        )

    role_service = RoleService(db)
    clearance_service = ClearanceService(db)
    active_role_tokens = role_service.get_active_role_tokens(user.id)
    # Preserve previous fallback to latest token when none are active
    if not active_role_tokens:
        latest = role_service.get_latest_role_token(user.id)
        if latest:
            active_role_tokens = [latest]
    active_clearances = clearance_service.get_all_active_clearances(user.id)
    if not active_clearances:
        single = clearance_service.get_user_clearance(user.id)
        if single:
            active_clearances = [single]

    role_tokens_payload = [role_service.serialize_role_token(t) for t in active_role_tokens] if active_role_tokens else []
    clearance_tokens_payload = [clearance_service.serialize_clearance_token(c) for c in active_clearances] if active_clearances else []
    base_role = "ADMINISTRATOR" if user.role == "ADMINISTRATOR" else None

    user.last_login = datetime.utcnow()
    db.commit()

    audit.append_event(
        event_type="AUTH",
        action="LOGIN_SUCCESS",
        actor_id=user.id,
        details={"email": user.email},
    )

    return {
        "message": "Authentication successful",
        "access_token": create_access_token(
            {
                "sub": user.id,
                "role_tokens": role_tokens_payload,
                "clearance_tokens": clearance_tokens_payload,
                "base_role": base_role,
            }
        ),
        "token_type": "bearer",
        "user_id": user.id,
        "email": user.email,
        "permissions": service.get_user_permissions(user.id),
    }


@router.post("/logout")
async def logout(current_user=Depends(get_current_user), db: Session = Depends(get_db)):
    """Logs out the current user"""
    AuditService(db).append_event(
        event_type="AUTH",
        action="LOGOUT",
        actor_id=current_user.id if current_user else None,
        details={"user_id": getattr(current_user, "id", None)},
    )
    return {"message": "Logged out successfully"}


@router.post("/activate")
async def activate(request: ActivateRequest, db: Session = Depends(get_db)):
    """Activates a new account into the system, using an already created username and one time password"""
    service = UserService(db)
    
    try:
        user = service.activate_user(request.username, request.one_time_password)
        return {
            "message": "Account activated successfully",
            "user_id": user.id,
            "email": user.email
        }
    except ValueError as e:
        if "User not found" in str(e):
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=str(e)
            )
        elif "already activated" in str(e):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(e)
            )
        else:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=str(e)
            )
