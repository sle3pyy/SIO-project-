"""
Clearance service for managing user security clearances
"""

import json
from datetime import datetime, timedelta
from typing import List, Optional

from sqlalchemy.orm import Session

from app.models.clearance import ClearanceRevocation, UserClearance
from app.models.department import Department
from app.models.user import User
from app.services.audit_service import AuditService
from app.utils.signing import SigningKeyError, sign_payload, verify_signature


class ClearanceService:
    """Service for managing user security clearances and MLS operations"""
    
    # Security level hierarchy for Bell-LaPadula comparisons
    SECURITY_LEVELS = {
        'UNCLASSIFIED': 0,
        'CONFIDENTIAL': 1,
        'SECRET': 2,
        'TOP_SECRET': 3
    }
    
    def __init__(self, db: Session):
        self.db = db
    
    def create_clearance(
        self, 
        user_id: int, 
        clearance_level: str,
        authorized_departments: List[int],
        expires_at: datetime,
        issued_by: int,
        justification: str = None,
        issuer_role: str | None = None,
    ) -> UserClearance:
        """
        Create a new security clearance for a user (Security Officer only)
        """
        # Validate user exists
        user = self.db.query(User).filter(User.id == user_id).first()
        if not user:
            raise ValueError("User not found")
        
        # Validate issuer is Security Officer only (based on token role if provided)
        issuer = self.db.query(User).filter(User.id == issued_by).first()
        effective_role = issuer_role or (issuer.role if issuer else None)
        if not issuer or effective_role != "SECURITY_OFFICER":
            raise ValueError("Only Security Officers can issue clearances")
        
        # Validate security level
        if clearance_level not in self.SECURITY_LEVELS:
            raise ValueError(f"Invalid security level. Must be one of: {list(self.SECURITY_LEVELS.keys())}")
        
        # Validate departments exist
        dept_count = self.db.query(Department).filter(Department.id.in_(authorized_departments)).count()
        if dept_count != len(authorized_departments):
            raise ValueError("One or more departments do not exist")
        
        # Create new clearance
        clearance = UserClearance(
            user_id=user_id,
            clearance_level=clearance_level,
            expires_at=expires_at,
            issued_by=issued_by,
            justification=justification,
            token_signature=self._generate_signature(user_id, clearance_level, authorized_departments, expires_at)
        )
        
        # Set authorized departments
        clearance.set_authorized_departments(authorized_departments)
        
        self.db.add(clearance)
        self.db.commit()
        self.db.refresh(clearance)

        # Log issuance, especially Trusted Officer actions with justification
        audit = AuditService(self.db)
        audit.append_event(
            event_type="CLEARANCE",
            action="ISSUE_CLEARANCE",
            actor_id=issued_by,
            details={
                "target_user_id": user_id,
                "clearance_level": clearance_level,
                "expires_at": expires_at.isoformat(),
                "justification": justification,
            },
        )
        
        return clearance
    
    def get_user_clearance(self, user_id: int) -> Optional[UserClearance]:
        """Get the active clearance for a user"""
        clearance = self.db.query(UserClearance).filter(
            UserClearance.user_id == user_id,
            UserClearance.is_active == True,
            UserClearance.expires_at > datetime.utcnow()
        ).first()

        # Double-check validity, signature, and revocation
        if clearance:
            if not self.is_clearance_valid(clearance) or not self.verify_clearance_signature(clearance):
                return None

            revocation = (
                self.db.query(ClearanceRevocation)
                .filter(ClearanceRevocation.clearance_id == clearance.id)
                .order_by(ClearanceRevocation.revoked_at.desc())
                .first()
            )
            if revocation and not self.verify_revocation_signature(revocation):
                return None
            if revocation:
                return None
            
        return clearance

    def get_all_active_clearances(self, user_id: int) -> list[UserClearance]:
        """Return all active, unrevoked, unexpired clearances for the user."""
        clearances = (
            self.db.query(UserClearance)
            .filter(
                UserClearance.user_id == user_id,
                UserClearance.is_active == True,
                UserClearance.expires_at > datetime.utcnow(),
            )
            .all()
        )
        valid: list[UserClearance] = []
        for c in clearances:
            if not self.is_clearance_valid(c) or not self.verify_clearance_signature(c):
                continue
            revocation = (
                self.db.query(ClearanceRevocation)
                .filter(ClearanceRevocation.clearance_id == c.id)
                .order_by(ClearanceRevocation.revoked_at.desc())
                .first()
            )
            if revocation and self.verify_revocation_signature(revocation):
                continue
            if revocation:
                continue
            valid.append(c)
        return valid

    def get_clearance_by_id(self, user_id: int, clearance_id: int) -> Optional[UserClearance]:
        from app.models.clearance import ClearanceRevocation
        clearance = (
            self.db.query(UserClearance)
            .filter(
                UserClearance.id == clearance_id,
                UserClearance.user_id == user_id,
                UserClearance.is_active == True,
                UserClearance.expires_at > datetime.utcnow(),
            )
            .first()
        )
        if not clearance:
            return None
        revocation = (
            self.db.query(ClearanceRevocation)
            .filter(ClearanceRevocation.clearance_id == clearance.id)
            .order_by(ClearanceRevocation.revoked_at.desc())
            .first()
        )
        if revocation and not self.verify_revocation_signature(revocation):
            return None
        if revocation:
            return None
        return clearance

    def serialize_clearance_token(self, clearance: UserClearance) -> dict:
        """Return a dict payload suitable for clients to present per request."""
        return {
            "id": clearance.id,
            "user_id": clearance.user_id,
            "clearance_level": clearance.clearance_level,
            "authorized_departments": clearance.get_authorized_departments(),
            "issued_by": clearance.issued_by,
            "issued_at": clearance.issued_at.isoformat() if clearance.issued_at else None,
            "expires_at": clearance.expires_at.isoformat(),
            "justification": clearance.justification,
            "token_signature": clearance.token_signature,
        }

    def validate_clearance_token_payload(self, token_payload: str | dict, user_id: int) -> Optional[UserClearance]:
        """
        Validate a presented clearance token payload against signature, expiry, revocation, and ownership.
        Expected fields: id, user_id, clearance_level, authorized_departments, expires_at, token_signature.
        """
        import json

        try:
            data = json.loads(token_payload) if isinstance(token_payload, str) else token_payload
        except Exception:
            return None

        required = {"id", "user_id", "clearance_level", "authorized_departments", "expires_at", "token_signature"}
        if not all(k in data for k in required):
            return None

        try:
            token_id = int(data["id"])
            uid = int(data["user_id"])
            expires_at = datetime.fromisoformat(data["expires_at"])
            departments = data.get("authorized_departments", [])
        except Exception:
            return None

        if uid != user_id:
            return None

        payload = json.dumps(
            {
                "user_id": uid,
                "level": data["clearance_level"],
                "departments": sorted(departments),
                "expires_at": expires_at.isoformat(),
            },
            sort_keys=True,
        ).encode("utf-8")

        if not verify_signature(payload, data["token_signature"]):
            return None

        # Cross-check DB for revocation/active state
        clearance = self.db.query(UserClearance).filter(UserClearance.id == token_id).first()
        if not clearance or clearance.user_id != user_id:
            return None
        if not self.is_clearance_valid(clearance):
            return None
        revocation = (
            self.db.query(ClearanceRevocation)
            .filter(ClearanceRevocation.clearance_id == clearance.id)
            .order_by(ClearanceRevocation.revoked_at.desc())
            .first()
        )
        if revocation and self.verify_revocation_signature(revocation):
            return None
        return clearance
    
    def revoke_clearance(self, clearance_id: int, revoked_by: int, reason: str = None, revoker_role: str | None = None) -> bool:
        """Revoke a user's clearance (Security Officer only)"""
        # Validate revoker is Security Officer
        revoker = self.db.query(User).filter(User.id == revoked_by).first()
        effective_role = revoker_role or (revoker.role if revoker else None)
        if not revoker or effective_role != "SECURITY_OFFICER":
            raise ValueError("Only Security Officers can revoke clearances")
        
        clearance = self.db.query(UserClearance).filter(UserClearance.id == clearance_id).first()
        if not clearance:
            return False
        
        revoked_at = datetime.utcnow()
        clearance.is_active = False
        revocation = ClearanceRevocation(
            clearance_id=clearance_id,
            revoked_by=revoked_by,
            reason=reason,
            signature=self._generate_revocation_signature(clearance_id, revoked_by, revoked_at, reason),
            revoked_at=revoked_at,
        )
        self.db.add(revocation)
        self.db.commit()

        audit = AuditService(self.db)
        audit.append_event(
            event_type="CLEARANCE",
            action="REVOKE_CLEARANCE",
            actor_id=revoked_by,
            details={
                "clearance_id": clearance_id,
                "revoked_user_id": clearance.user_id,
                "reason": reason,
            },
        )
        return True

    def list_user_clearances(self, user_id: int, include_inactive: bool = False) -> List[UserClearance]:
        """Get all clearances for a user"""
        query = self.db.query(UserClearance).filter(UserClearance.user_id == user_id)
        
        if not include_inactive:
            query = query.filter(UserClearance.is_active == True)
        
        return query.order_by(UserClearance.issued_at.desc()).all()
    
    def _generate_revocation_signature(
        self,
        clearance_id: int,
        revoked_by: int,
        revoked_at: datetime,
        reason: str | None,
    ) -> str:
        """Create a signed payload for clearance revocation metadata."""
        payload = json.dumps(
            {
                "clearance_id": clearance_id,
                "revoked_by": revoked_by,
                "revoked_at": revoked_at.isoformat(),
                "reason": reason,
            },
            sort_keys=True,
        ).encode("utf-8")
        try:
            return sign_payload(payload)
        except SigningKeyError as exc:
            raise ValueError(f"Signing keys are not configured: {exc}") from exc

    def verify_revocation_signature(self, revocation: ClearanceRevocation) -> bool:
        """Verify the cryptographic signature of a revocation record."""
        payload = json.dumps(
            {
                "clearance_id": revocation.clearance_id,
                "revoked_by": revocation.revoked_by,
                "revoked_at": revocation.revoked_at.isoformat(),
                "reason": revocation.reason,
            },
            sort_keys=True,
        ).encode("utf-8")
        return verify_signature(payload, revocation.signature)
    
    def _generate_signature(self, user_id: int, level: str, departments: List[int], expires_at: datetime) -> str:
        """
        Generate cryptographic signature for clearance token using the system signing key.
        """
        payload = json.dumps(
            {
                "user_id": user_id,
                "level": level,
                "departments": sorted(departments),
                "expires_at": expires_at.isoformat(),
            },
            sort_keys=True,
        ).encode("utf-8")
        try:
            return sign_payload(payload)
        except SigningKeyError as exc:
            raise ValueError(f"Signing keys are not configured: {exc}") from exc
    
    def verify_clearance_signature(self, clearance: UserClearance) -> bool:
        """
        Verify the cryptographic signature of a clearance token.
        """
        payload = json.dumps(
            {
                "user_id": clearance.user_id,
                "level": clearance.clearance_level,
                "departments": sorted(self.get_authorized_departments(clearance)),
                "expires_at": clearance.expires_at.isoformat(),
            },
            sort_keys=True,
        ).encode("utf-8")
        return verify_signature(payload, clearance.token_signature)
    
    # Helper methods for clearance objects (moved from model)
    def get_authorized_departments(self, clearance: UserClearance) -> List[int]:
        """Get list of authorized department IDs from clearance"""
        if clearance.authorized_departments:
            return json.loads(clearance.authorized_departments)
        return []
    
    def set_authorized_departments(self, clearance: UserClearance, dept_ids: List[int]) -> None:
        """Set authorized department IDs for clearance"""
        clearance.authorized_departments = json.dumps(dept_ids)
    
    def is_clearance_valid(self, clearance: UserClearance) -> bool:
        """Check if clearance is still valid (not expired and active)"""
        return clearance.is_active and clearance.expires_at > datetime.utcnow()
    
    def can_access_department(self, clearance: UserClearance, dept_id: int) -> bool:
        """Check if clearance allows access to a specific department"""
        return dept_id in self.get_authorized_departments(clearance)
    
    def can_read_file_with_classification(
        self,
        user_id: int,
        file_level: str,
        file_departments: List[int],
        user_role: str | None = None,
        justification: str | None = None,
        clearance: UserClearance | None = None,
    ) -> tuple[bool, str]:
        """
        Bell-LaPadula Simple Security Property (No Read Up):
        Level(Subject) ≥ Level(Object) AND Departments(Subject) ⊇ Departments(Object)
        
        Returns: (can_read, reason)
        """
        audit = AuditService(self.db)
        if not clearance:
            # Allow trusted officer override only when explicitly justified
            if user_role == "TRUSTED_OFFICER" and justification:
                audit.append_event(
                    event_type="CLEARANCE",
                    action="TRUSTED_OVERRIDE_READ",
                    actor_id=user_id,
                    details={
                        "file_level": file_level,
                        "file_departments": file_departments,
                        "reason": "no_clearance",
                        "justification": justification,
                    },
                )
                return True, "Trusted Officer override (no clearance)"
            audit.append_event(
                event_type="CLEARANCE",
                action="READ_DENY",
                actor_id=user_id,
                details={"file_level": file_level, "file_departments": file_departments, "reason": "no_clearance"},
            )
            return False, "User has no active clearance token"

        def _trusted_override(reason: str):
            if user_role != "TRUSTED_OFFICER":
                return False, reason
            if not justification:
                reason_text = f"{reason} (Trusted Officer override requires justification)"
                audit.append_event(
                    event_type="CLEARANCE",
                    action="TRUSTED_OVERRIDE_DENY",
                    actor_id=user_id,
                    details={
                        "file_level": file_level,
                        "file_departments": file_departments,
                        "reason": "Missing justification",
                        "base_reason": reason,
                    },
                )
                return False, reason_text

            audit.append_event(
                event_type="CLEARANCE",
                action="TRUSTED_OVERRIDE_READ",
                actor_id=user_id,
                details={
                    "file_level": file_level,
                    "file_departments": file_departments,
                    "reason": reason,
                    "justification": justification,
                },
            )
            return True, "Trusted Officer override"

        # Check clearance level (user must have >= file level)
        user_level = self.SECURITY_LEVELS.get(clearance.clearance_level, 0)
        file_level_num = self.SECURITY_LEVELS.get(file_level, 0)
        
        if user_level < file_level_num:
            allowed, override_reason = _trusted_override(f"Insufficient clearance level: {clearance.clearance_level} < {file_level}")
            if not allowed:
                audit.append_event(
                    event_type="CLEARANCE",
                    action="READ_DENY",
                    actor_id=user_id,
                    details={"file_level": file_level, "file_departments": file_departments, "reason": override_reason},
                )
            return allowed, override_reason
        
        # Check departments: user must have ALL departments of the file (Superset)
        user_depts = set(clearance.get_authorized_departments())
        file_depts = set(file_departments)
        
        # Departments(Subject) ⊇ Departments(Object)
        # If file has no departments, it's public/org-wide, so access is allowed (provided level check passes)
        if not file_depts.issubset(user_depts):
            allowed, override_reason = _trusted_override(f"User missing required departments: {file_depts - user_depts}")
            if not allowed:
                audit.append_event(
                    event_type="CLEARANCE",
                    action="READ_DENY",
                    actor_id=user_id,
                    details={"file_level": file_level, "file_departments": file_departments, "reason": override_reason},
                )
            return allowed, override_reason
        
        return True, "Access granted"
    
    def can_write_file_with_classification(
        self,
        user_id: int,
        file_level: str,
        file_departments: List[int],
        user_role: str | None = None,
        justification: str | None = None,
        clearance: UserClearance | None = None,
    ) -> tuple[bool, str]:
        """
        Bell-LaPadula *-Property (No Write Down):
        Level(Subject) ≤ Level(Object) AND Departments(Subject) ⊆ Departments(Object)
        
        Returns: (can_write, reason)
        """
        audit = AuditService(self.db)
        if not clearance:
            # Allow trusted officer override only when explicitly justified
            if user_role == "TRUSTED_OFFICER" and justification:
                audit.append_event(
                    event_type="CLEARANCE",
                    action="TRUSTED_OVERRIDE_WRITE",
                    actor_id=user_id,
                    details={
                        "file_level": file_level,
                        "file_departments": file_departments,
                        "reason": "no_clearance",
                        "justification": justification,
                    },
                )
                return True, "Trusted Officer override (no clearance)"
            audit.append_event(
                event_type="CLEARANCE",
                action="WRITE_DENY",
                actor_id=user_id,
                details={"file_level": file_level, "file_departments": file_departments, "reason": "no_clearance"},
            )
            return False, "User has no active clearance token"

        def _trusted_override(reason: str):
            if user_role != "TRUSTED_OFFICER":
                return False, reason
            if not justification:
                audit.append_event(
                    event_type="CLEARANCE",
                    action="TRUSTED_OVERRIDE_DENY",
                    actor_id=user_id,
                    details={
                        "file_level": file_level,
                        "file_departments": file_departments,
                        "reason": "Missing justification",
                        "base_reason": reason,
                    },
                )
                return False, "Trusted Officer override requires justification"

            audit.append_event(
                event_type="CLEARANCE",
                action="TRUSTED_OVERRIDE_WRITE",
                actor_id=user_id,
                details={
                    "file_level": file_level,
                    "file_departments": file_departments,
                    "reason": reason,
                    "justification": justification,
                },
            )
            return True, "Trusted Officer override"

        # Check clearance level (user must have <= file level)
        user_level = self.SECURITY_LEVELS.get(clearance.clearance_level, 0)
        file_level_num = self.SECURITY_LEVELS.get(file_level, 0)

        if user_level < file_level_num:
            allowed, override_reason = _trusted_override(f"Insufficient clearance level: {clearance.clearance_level} < {file_level}")
            if not allowed:
                audit.append_event(
                    event_type="CLEARANCE",
                    action="WRITE_DENY",
                    actor_id=user_id,
                    details={"file_level": file_level, "file_departments": file_departments, "reason": override_reason},
                )
            return allowed, override_reason

        if user_level > file_level_num:
            allowed, override_reason = _trusted_override("Cannot write down: subject clearance is higher than file classification")
            if not allowed:
                audit.append_event(
                    event_type="CLEARANCE",
                    action="WRITE_DENY",
                    actor_id=user_id,
                    details={"file_level": file_level, "file_departments": file_departments, "reason": override_reason},
                )
            return allowed, override_reason
        
        # Check departments: file departments must be within user's authorized departments
        user_depts = set(clearance.get_authorized_departments())
        file_depts = set(file_departments)
        
        # Allow writing to any subset of the user's authorized departments
        if not file_depts.issubset(user_depts):
            allowed, override_reason = _trusted_override(f"User missing required departments: {file_depts - user_depts}")
            if not allowed:
                audit.append_event(
                    event_type="CLEARANCE",
                    action="WRITE_DENY",
                    actor_id=user_id,
                    details={"file_level": file_level, "file_departments": file_departments, "reason": override_reason},
                )
            return allowed, override_reason
        
        return True, "Write access granted"
    
    def get_allowed_classification_levels_for_read(self, user_id: int) -> List[str]:
        """Deprecated: clearance token required."""
        return []
    
    def get_allowed_classification_levels_for_write(self, user_id: int) -> List[str]:
        """Deprecated: clearance token required."""
        return []
