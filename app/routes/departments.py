"""
Department management routes (Administrator Only)
"""

from fastapi import APIRouter, HTTPException, Depends, status
from sqlalchemy.orm import Session
from app.utils.database import get_db
from app.utils.rbac import require_roles
from app.utils.roles import get_effective_role
from app.services.department_service import DepartmentService
from app.services.audit_service import AuditService
from app.shcemas.department_schemas import DepartmentCreate, DepartmentResponse
from typing import List

router = APIRouter(prefix="/api/departments", tags=["departments"])

@router.post("/", response_model=DepartmentResponse)
async def create_department(
    department: DepartmentCreate,
    db: Session = Depends(get_db),
    current_user=Depends(require_roles("ADMINISTRATOR"))
):
    """Creates a new department (Administrator Only)"""
    service = DepartmentService(db)
    audit = AuditService(db)

    try:
        eff_role = get_effective_role(current_user)
        new_department = service.create_department(
            name=department.name,
            description=department.description,
            created_by=current_user.id,
            creator_role=eff_role,
        )
        audit.append_event(
            event_type="DEPARTMENT",
            action="CREATE_DEPARTMENT",
            actor_id=current_user.id,
            details={"department_id": new_department.id, "name": new_department.name}
        )
        return new_department
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e)
        )


@router.get("/", response_model=List[DepartmentResponse])
async def get_departments(
    db: Session = Depends(get_db),
    current_user=Depends(require_roles("ADMINISTRATOR"))
):
    """Retrieves a list of all departments (Administrator Only)"""
    service = DepartmentService(db)
    audit = AuditService(db)
    departments = service.list_departments()
    audit.append_event(
        event_type="DEPARTMENT",
        action="LIST_DEPARTMENTS",
        actor_id=current_user.id,
        details={"returned_count": len(departments)}
    )
    return departments


@router.delete("/{dept_id}")
async def delete_department(
    dept_id: int,
    db: Session = Depends(get_db),
    current_user=Depends(require_roles("ADMINISTRATOR"))
):
    """Deletes a department (Administrator Only)"""
    service = DepartmentService(db)
    audit = AuditService(db)

    try:
        eff_role = get_effective_role(current_user)
        success = service.delete_department(dept_id, deleted_by=current_user.id, deleter_role=eff_role)
        if not success:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Department not found"
            )
        audit.append_event(
            event_type="DEPARTMENT",
            action="DELETE_DEPARTMENT",
            actor_id=current_user.id,
            details={"department_id": dept_id}
        )
        
        return {"message": "Department deleted successfully"}
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e)
        )
