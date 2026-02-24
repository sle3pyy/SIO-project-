"""
Department service for managing organizational departments
"""

from datetime import datetime
from typing import List, Optional

from sqlalchemy.orm import Session

from app.models.clearance import UserClearance
from app.models.department import Department
from app.models.file_transfer import FileTransfer
from app.models.user import User


class DepartmentService:
    """Service for managing organizational departments"""
    
    def __init__(self, db: Session):
        self.db = db
    
    def create_department(self, name: str, description: str = None, created_by: int = None, creator_role: str | None = None) -> Department:
        """Create a new department (Administrator only, token role required)"""
        if created_by:
            creator = self.db.query(User).filter(User.id == created_by).first()
            effective_role = creator_role or (creator.role if creator else None)
            if not creator or effective_role != "ADMINISTRATOR":
                raise ValueError("Only Administrators can create departments")
        
        # Check if department name already exists
        existing_dept = self.db.query(Department).filter(Department.name == name).first()
        if existing_dept:
            raise ValueError("Department with this name already exists")
        
        # Create new department
        department = Department(
            name=name,
            description=description,
            created_by=created_by or 1  # Default to admin user ID 1
        )
        
        self.db.add(department)
        self.db.commit()
        self.db.refresh(department)
        
        return department
    
    def get_department_by_id(self, dept_id: int) -> Optional[Department]:
        """Get department by ID"""
        return self.db.query(Department).filter(Department.id == dept_id).first()
    
    def get_department_by_name(self, name: str) -> Optional[Department]:
        """Get department by name"""
        return self.db.query(Department).filter(Department.name == name).first()
    
    def list_departments(self) -> List[Department]:
        """Get all departments"""
        return self.db.query(Department).order_by(Department.name).all()
    
    def update_department(self, dept_id: int, name: str = None, description: str = None, updated_by: int = None, updater_role: str | None = None) -> Optional[Department]:
        """Update department (Administrator only, token role required)"""
        if updated_by:
            updater = self.db.query(User).filter(User.id == updated_by).first()
            effective_role = updater_role or (updater.role if updater else None)
            if not updater or effective_role != "ADMINISTRATOR":
                raise ValueError("Only Administrators can update departments")
        
        department = self.get_department_by_id(dept_id)
        if not department:
            return None
        
        if name and name != department.name:
            # Check if new name already exists
            existing_dept = self.db.query(Department).filter(Department.name == name).first()
            if existing_dept:
                raise ValueError("Department with this name already exists")
            department.name = name
        
        if description is not None:
            department.description = description
        
        self.db.commit()
        self.db.refresh(department)
        
        return department
    
    def delete_department(self, dept_id: int, deleted_by: int = None, deleter_role: str | None = None) -> bool:
        """Delete department (Administrator only, token role required)"""
        if deleted_by:
            deleter = self.db.query(User).filter(User.id == deleted_by).first()
            effective_role = deleter_role or (deleter.role if deleter else None)
            if not deleter or effective_role != "ADMINISTRATOR":
                raise ValueError("Only Administrators can delete departments")
        
        department = self.get_department_by_id(dept_id)
        if not department:
            return False
        
        # Prevent removal when in use by active clearances or non-expired transfers
        now = datetime.utcnow()
        active_clearances = (
            self.db.query(UserClearance)
            .filter(UserClearance.is_active == True, UserClearance.expires_at > now)
            .all()
        )
        if any(dept_id in clearance.get_authorized_departments() for clearance in active_clearances):
            raise ValueError("Department is referenced by active clearances")

        active_transfers = (
            self.db.query(FileTransfer)
            .filter(FileTransfer.expires_at > now)
            .all()
        )
        if any(dept_id in transfer.get_departments() for transfer in active_transfers):
            raise ValueError("Department is referenced by active file transfers")
        
        self.db.delete(department)
        self.db.commit()
        
        return True
    
    def get_departments_by_ids(self, dept_ids: List[int]) -> List[Department]:
        """Get multiple departments by their IDs"""
        if not dept_ids:
            return []
        
        return self.db.query(Department).filter(Department.id.in_(dept_ids)).all()
    
    def validate_departments_exist(self, dept_ids: List[int]) -> tuple[bool, List[int]]:
        """
        Validate that all department IDs exist
        Returns (all_exist, missing_ids)
        """
        if not dept_ids:
            return True, []
        
        existing_depts = self.get_departments_by_ids(dept_ids)
        existing_ids = {dept.id for dept in existing_depts}
        missing_ids = [dept_id for dept_id in dept_ids if dept_id not in existing_ids]
        
        return len(missing_ids) == 0, missing_ids
