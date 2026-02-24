"""
Audit log routes for Auditor-only access.
"""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from app.utils.database import get_db
from app.utils.rbac import require_roles
from app.services.audit_service import AuditService
from app.shcemas.audit_schemas import AuditValidationRequest

router = APIRouter(prefix="/api/audit", tags=["audit"])


@router.get("/log")
async def get_audit_log(
    db: Session = Depends(get_db),
    current_user=Depends(require_roles("AUDITOR")),
):
    """
    Retrieves the complete, ordered hash-chain audit log. (Auditor only)
    """
    service = AuditService(db)
    return service.build_log_view()


@router.put("/validate")
async def validate_audit_log(
    request: AuditValidationRequest,
    db: Session = Depends(get_db),
    current_user=Depends(require_roles("AUDITOR")),
):
    """
    Adds a validation object to a given log entry. (Auditor only)
    """
    service = AuditService(db)
    try:
        validation = service.add_validation(
            log_entry_id=request.log_entry_id,
            auditor_id=current_user.id,
            signature=request.signature,
            document=request.document,
        )
        return {
            "message": "Validation recorded successfully",
            "validation_id": validation.id,
            "log_entry_id": validation.audit_log_id,
        }
    except ValueError as e:
        status_code = (
            status.HTTP_404_NOT_FOUND
            if "not found" in str(e).lower()
            else status.HTTP_400_BAD_REQUEST
        )
        raise HTTPException(status_code=status_code, detail=str(e))
