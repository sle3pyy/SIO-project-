"""
User service for managing user accounts and authentication
"""

import base64
import hashlib
import hmac
import json
import os
import secrets
import string
from typing import Optional

from sqlalchemy.orm import Session

from app.models.user import User
from app.services.role_service import RoleService
from app.utils.roles import get_effective_role

# PBKDF2 configuration for password hashing
PBKDF2_ITERATIONS = 600_000  # OWASP recommendation for SHA-256
PBKDF2_HASH_ALGO = "sha256"
PBKDF2_SALT_LENGTH = 32
PBKDF2_KEY_LENGTH = 32


class UserService:
    """Service for managing user accounts"""
    
    def __init__(self, db: Session):
        self.db = db
    
    def create_user(
        self, 
        username: str, 
        email: str, 
        name: str,
        role: str = 'USER',
        created_by: int = None,
        creator_role: str | None = None,
    ) -> tuple[User, str]:
        """
        Create a new user with one-time password (Administrator only)
        Returns (user, one_time_password)
        """
        if created_by:
            creator = self.db.query(User).filter(User.id == created_by).first()
            effective_role = creator_role or (creator.role if creator else None)
            if not creator or effective_role != "ADMINISTRATOR":
                raise ValueError("Only Administrators can create users")
        
        # Check if username/email already exists
        existing_user = self.db.query(User).filter(
            (User.username == username) | (User.email == email)
        ).first()
        if existing_user:
            raise ValueError("Username or email already exists")
        
        # Generate one-time password
        otp = self._generate_one_time_password()
        
        # Create user
        user = User(
            username=username,
            email=email,
            name=name,
            role="ADMINISTRATOR" if role == "ADMINISTRATOR" else "USER",
            one_time_password=otp,
            is_active=False,
            is_activated=False
        )
        
        self.db.add(user)
        self.db.commit()
        self.db.refresh(user)
        
        return user, otp
    
    def activate_user(self, username: str, one_time_password: str) -> User:
        """Activate user account with OTP (accepts username or email identifier)"""
        user = (
            self.db.query(User)
            .filter((User.email == username) | (User.username == username))
            .first()
        )
        if not user:
            raise ValueError("User not found")
        
        if user.is_activated:
            raise ValueError("User is already activated")
        
        if not user.one_time_password or user.one_time_password != one_time_password:
            raise ValueError("Invalid one-time password")
        
        # Activate user
        user.is_active = True
        user.is_activated = True
        # Use the one-time password as the initial login password
        user.password_hash = self._hash_password(one_time_password)
        user.one_time_password = None
        
        self.db.commit()
        self.db.refresh(user)
        
        return user
    
    def get_user_by_id(self, user_id: int) -> Optional[User]:
        """Get user by ID"""
        return self.db.query(User).filter(User.id == user_id).first()
    
    def get_user_by_email(self, email: str) -> Optional[User]:
        """Get user by email"""
        return self.db.query(User).filter(User.email == email).first()
    
    def get_user_by_username(self, username: str) -> Optional[User]:
        """Get user by username"""
        return self.db.query(User).filter(User.username == username).first()
    
    def list_users(self, include_inactive: bool = False):
        """List all users"""
        query = self.db.query(User)
        if not include_inactive:
            query = query.filter(User.is_active == True)
        
        return query.order_by(User.created_at).all()
    
    def update_user_role(self, user_id: int, new_role: str, updated_by: int = None, expires_at=None, justification: str | None = None, updater_role: str | None = None) -> tuple[User, object]:
        """
        Update user role by issuing a role token (Administrator or Security Officer only).
        """
        from app.services.role_service import RoleService
        from datetime import datetime

        # Validate updater has permission
        if updated_by:
            updater = self.db.query(User).filter(User.id == updated_by).first()
            effective_role = updater_role or get_effective_role(updater)
            if not updater or effective_role not in ("ADMINISTRATOR", "SECURITY_OFFICER"):
                raise ValueError("Only Administrators or Security Officers can update user roles")
        
        user = self.get_user_by_id(user_id)
        if not user:
            raise ValueError("User not found")

        # Administrator account is immutable
        if user.role == "ADMINISTRATOR":
            raise ValueError("Administrator account cannot be modified")
        
        # Validate role
        valid_roles = ['ADMINISTRATOR', 'SECURITY_OFFICER', 'TRUSTED_OFFICER', 'USER', 'AUDITOR']
        if new_role not in valid_roles:
            raise ValueError(f"Invalid role. Must be one of: {valid_roles}")

        # Do not allow promoting anyone to Administrator via this endpoint
        if new_role == 'ADMINISTRATOR':
            raise ValueError("Cannot assign Administrator role")

        # Parse optional expiry
        if expires_at and isinstance(expires_at, str):
            expires_at = datetime.fromisoformat(expires_at)

        role_service = RoleService(self.db)
        token = role_service.issue_role_token(
            user_id=user_id,
            role=new_role,
            issued_by=updated_by or user_id,
            expires_at=expires_at,
            justification=justification,
            issuer_role=updater_role,
        )

        # RoleService already syncs user via tokens; refresh and return
        self.db.refresh(user)
        return user, token
    
    def delete_user(self, user_id: int, deleted_by: int | None = None, deleter_role: str | None = None) -> bool:
        """Permanently delete a user and related artifacts (Administrator only)."""
        # Validate deleter is Administrator
        if deleted_by:
            deleter = self.db.query(User).filter(User.id == deleted_by).first()
            effective_role = deleter_role or get_effective_role(deleter)
            if not deleter or effective_role != "ADMINISTRATOR":
                raise ValueError("Only Administrators can delete users")

        user = self.get_user_by_id(user_id)
        if not user:
            return False

        # Guard administrator account
        if user.role == "ADMINISTRATOR":
            raise ValueError("Administrator account cannot be deleted")

        # Remove dependent records to avoid orphaned data and FK constraint errors
        from sqlalchemy import or_
        from app.models.clearance import UserClearance
        from app.models.role_token import RoleToken, RoleRevocation
        from app.models.user_keypair import UserKeyPair
        from app.models.audit import AuditLog, AuditValidation

        # Role tokens issued to or by this user
        token_ids = [
            t.id for (t,) in self.db.query(RoleToken.id).filter(
                or_(RoleToken.user_id == user_id, RoleToken.issued_by == user_id)
            ).all()
        ]
        if token_ids:
            self.db.query(RoleRevocation).filter(
                or_(RoleRevocation.role_token_id.in_(token_ids), RoleRevocation.revoked_by == user_id)
            ).delete(synchronize_session=False)
            self.db.query(RoleToken).filter(RoleToken.id.in_(token_ids)).delete(synchronize_session=False)

        # Clearances issued to or by this user
        self.db.query(UserClearance).filter(
            or_(UserClearance.user_id == user_id, UserClearance.issued_by == user_id)
        ).delete(synchronize_session=False)

        # Key pairs for the user
        self.db.query(UserKeyPair).filter(UserKeyPair.user_id == user_id).delete(synchronize_session=False)

        # Audit entries referencing this user: null actor, remove validations by the user
        self.db.query(AuditLog).filter(AuditLog.actor_id == user_id).update(
            {"actor_id": None}, synchronize_session=False
        )
        self.db.query(AuditValidation).filter(AuditValidation.auditor_id == user_id).delete(synchronize_session=False)

        # Finally delete the user
        self.db.delete(user)
        self.db.commit()
        return True
    
    def _generate_one_time_password(self, length: int = 12) -> str:
        """Generate a secure one-time password"""
        alphabet = string.ascii_letters + string.digits
        return ''.join(secrets.choice(alphabet) for _ in range(length))

    # --- Password utilities using PBKDF2 ---
    def _hash_password(self, password: str) -> str:
        """
        Hash a password using PBKDF2-HMAC-SHA256.
        
        Returns a string in format: salt$iterations$hash (all base64-encoded).
        This follows security best practices with:
        - Random 32-byte salt per password
        - 600,000 iterations (OWASP 2023 recommendation)
        - SHA-256 as the underlying hash function
        """
        salt = os.urandom(PBKDF2_SALT_LENGTH)
        derived_key = hashlib.pbkdf2_hmac(
            PBKDF2_HASH_ALGO,
            password.encode("utf-8"),
            salt,
            PBKDF2_ITERATIONS,
            dklen=PBKDF2_KEY_LENGTH,
        )
        # Store as: base64(salt)$iterations$base64(derived_key)
        salt_b64 = base64.b64encode(salt).decode("utf-8")
        key_b64 = base64.b64encode(derived_key).decode("utf-8")
        return f"{salt_b64}${PBKDF2_ITERATIONS}${key_b64}"

    def verify_password(self, user: User, password: str) -> bool:
        """
        Verify a provided password against the stored PBKDF2 hash.
        
        Supports both legacy SHA-256 hashes (64 hex chars) and new PBKDF2 format.
        """
        if not user.password_hash:
            return False
        
        stored_hash = user.password_hash
        
        # Check if this is a legacy SHA-256 hash (64 hex characters, no '$')
        if "$" not in stored_hash and len(stored_hash) == 64:
            # Legacy verification for backwards compatibility
            computed = hashlib.sha256(password.encode("utf-8")).hexdigest()
            return hmac.compare_digest(computed, stored_hash)
        
        # PBKDF2 format: salt$iterations$hash
        try:
            parts = stored_hash.split("$")
            if len(parts) != 3:
                return False
            
            salt_b64, iterations_str, stored_key_b64 = parts
            salt = base64.b64decode(salt_b64)
            iterations = int(iterations_str)
            stored_key = base64.b64decode(stored_key_b64)
            
            # Derive key from provided password using same parameters
            computed_key = hashlib.pbkdf2_hmac(
                PBKDF2_HASH_ALGO,
                password.encode("utf-8"),
                salt,
                iterations,
                dklen=len(stored_key),
            )
            
            return hmac.compare_digest(computed_key, stored_key)
        except (ValueError, TypeError):
            return False
    
    # User role and permission checking methods
    def has_role(self, user_id: int, role_name: str) -> bool:
        """Check if user has a specific role"""
        user = self.get_user_by_id(user_id)
        if not user:
            return False
        return get_effective_role(user) == role_name
    
    def get_active_clearance(self, user_id: int):
        """Get user's current active and valid clearance"""
        from app.models.clearance import UserClearance
        from datetime import datetime
        
        return self.db.query(UserClearance).filter(
            UserClearance.user_id == user_id,
            UserClearance.is_active == True,
            UserClearance.expires_at > datetime.utcnow()
        ).first()
    
    def can_access_department(self, user_id: int, dept_id: int) -> bool:
        """Check if user can access a department based on their clearance"""
        clearance = self.get_active_clearance(user_id)
        if not clearance:
            return False
        
        import json
        authorized_depts = json.loads(clearance.authorized_departments) if clearance.authorized_departments else []
        return dept_id in authorized_depts
    
    def get_user_permissions(self, user_id: int) -> dict:
        """Get comprehensive permissions for a user"""
        user = self.get_user_by_id(user_id)
        if not user:
            return {}
        
        clearance = self.get_active_clearance(user_id)
        role_service = RoleService(self.db)
        active_role_token = role_service.get_active_role_token(user_id)
        # Use active role token when present; fall back only to ADMINISTRATOR from base column
        effective_role = active_role_token.role if active_role_token else ("ADMINISTRATOR" if user.role == "ADMINISTRATOR" else None)
        is_admin = effective_role == "ADMINISTRATOR"
        is_sec = effective_role == "SECURITY_OFFICER"
        is_trusted = effective_role == "TRUSTED_OFFICER"
        is_audit = effective_role == "AUDITOR"
        
        return {
            'user_id': user_id,
            'role': effective_role,
            'is_active': user.is_active,
            'is_activated': user.is_activated,
            'active_role_token': {
                'id': active_role_token.id,
                'role': active_role_token.role,
                'issued_by': active_role_token.issued_by,
                'issued_at': active_role_token.issued_at.isoformat(),
                'expires_at': active_role_token.expires_at.isoformat(),
                'justification': active_role_token.justification,
            } if active_role_token else None,
            'permissions': {
                'can_create_users': is_admin,
                'can_create_departments': is_admin,
                'can_issue_clearances': is_sec,
                'can_revoke_clearances': is_sec,
                'can_assign_roles': is_sec or is_admin,
                'can_view_audit_logs': is_audit,
                'can_bypass_mls': is_trusted
            },
            'clearance': {
                'has_active_clearance': clearance is not None,
                'clearance_level': clearance.clearance_level if clearance else None,
                'authorized_departments': json.loads(clearance.authorized_departments) if clearance and clearance.authorized_departments else [],
                'expires_at': clearance.expires_at.isoformat() if clearance else None
            } if clearance else None
        }
    
    def validate_user_action_permissions(self, user_id: int, action: str, target_user_id: int = None) -> tuple[bool, str]:
        """
        Validate if user has permission to perform a specific action
        Returns (has_permission, error_message)
        """
        user = self.get_user_by_id(user_id)
        if not user:
            return False, "User not found"
        
        if not user.is_active or not user.is_activated:
            return False, "User account is not active or activated"
        
        role_service = RoleService(self.db)
        active_role_token = role_service.get_active_role_token(user_id)
        # Use active role token when present; fall back to user's base role
        effective_role = active_role_token.role if active_role_token else ("ADMINISTRATOR" if user.role == "ADMINISTRATOR" else None)
        is_admin = effective_role == "ADMINISTRATOR"
        is_sec = effective_role == "SECURITY_OFFICER"
        is_trusted = effective_role == "TRUSTED_OFFICER"
        is_audit = effective_role == "AUDITOR"
        
        # Define action permissions
        action_permissions = {
            'create_user': is_admin,
            'delete_user': is_admin,
            'update_user_role': is_admin or is_sec,
            'create_department': is_admin,
            'delete_department': is_admin,
            'issue_clearance': is_sec,
            'revoke_clearance': is_sec,
            'view_audit_logs': is_audit,
            'emergency_access': is_trusted
        }
        
        has_permission = action_permissions.get(action, False)
        
        if not has_permission:
            return False, f"User does not have permission to {action.replace('_', ' ')}"
        
        # Additional validations for specific actions
        if action in ['delete_user', 'update_user_role'] and target_user_id:
            # Can't modify yourself (in some cases)
            if target_user_id == user_id and action == 'delete_user':
                return False, "Cannot delete your own account"
            
            # Can't modify the last administrator
            if action == 'delete_user':
                target_user = self.get_user_by_id(target_user_id)
                if target_user and target_user.role == 'ADMINISTRATOR':
                    admin_count = self.db.query(User).filter(
                        User.role == 'ADMINISTRATOR',
                        User.is_active == True
                    ).count()
                    if admin_count <= 1:
                        return False, "Cannot delete the last administrator"
        
        return True, "Permission granted"
