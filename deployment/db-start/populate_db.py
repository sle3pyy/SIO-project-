"""
Utility script to populate the database with one test user for each role category.
Run with `python deployment/db-start/populate_db.py` from the project root or via container entrypoint.
"""

from datetime import datetime, timedelta
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.append(str(ROOT_DIR))

from app.models import user, clearance, department, role_token, user_keypair 
from app.models.user import User
from app.models.department import Department
from app.services.clearance_service import ClearanceService
from app.services.department_service import DepartmentService
from app.services.role_service import RoleService
from app.services.user_service import UserService
from app.utils.database import SessionLocal, create_tables
from app.utils.signing import SigningKeyError, get_private_key, get_public_key

DEFAULT_PASSWORD = "TestPassword123!"
ROLE_TOKEN_DAYS_VALID = 90
CLEARANCE_DAYS_VALID = 180
DEFAULT_DEPARTMENTS = [
    {"name": "Engineering", "description": "Product and infrastructure"},
    {"name": "Finance", "description": "Financial operations"},
    {"name": "HR", "description": "People operations"},
]

DEFAULT_CLEARANCES = {
    "ADMINISTRATOR": {"level": "TOP_SECRET", "departments": ["Engineering", "Finance", "HR"]},
    "SECURITY_OFFICER": {"level": "TOP_SECRET", "departments": ["Engineering", "Finance", "HR"]},
    "TRUSTED_OFFICER": {"level": "SECRET", "departments": ["Engineering", "Finance"]},
    "AUDITOR": {"level": "SECRET", "departments": ["Finance"]},
    "USER": {"level": "CONFIDENTIAL", "departments": ["Engineering"]},
}

SEED_USERS = [
    {"username": "admin", "email": "admin@example.com", "name": "Admin User", "base_role": "ADMINISTRATOR", "token_role": "ADMINISTRATOR"},
    {"username": "security.officer", "email": "security@example.com", "name": "Security Officer", "base_role": "USER", "token_role": "SECURITY_OFFICER"},
    {"username": "trusted.officer", "email": "trusted@example.com", "name": "Trusted Officer", "base_role": "USER", "token_role": "TRUSTED_OFFICER"},
    {"username": "auditor", "email": "auditor@example.com", "name": "Audit User", "base_role": "USER", "token_role": "AUDITOR"},
    {"username": "standard.user", "email": "user@example.com", "name": "Standard User", "base_role": "USER", "token_role": "USER"},
]


def seed_users():
    """Wipe existing data and seed fresh users, role tokens, clearances."""
    create_tables()
    db = SessionLocal()
    user_service = UserService(db)
    clearance_service = ClearanceService(db)
    department_service = DepartmentService(db)
    role_service = RoleService(db)

    try:
        # Ensure signing keys are available; fail fast otherwise
        get_private_key()
        get_public_key()

        # Wipe existing data (order matters for FKs)
        from app.models.audit import AuditLog, AuditValidation
        from app.models.role_token import RoleToken, RoleRevocation
        from app.models.clearance import UserClearance, ClearanceRevocation
        from app.models.user_keypair import UserKeyPair
        from app.models.file_transfer import FileTransfer

        print("[reset] Clearing existing data...")
        db.query(AuditValidation).delete()
        db.query(AuditLog).delete()
        db.query(RoleRevocation).delete()
        db.query(RoleToken).delete()
        db.query(ClearanceRevocation).delete()
        db.query(UserClearance).delete()
        db.query(UserKeyPair).delete()
        db.query(FileTransfer).delete()
        db.query(Department).delete()
        db.query(User).delete()
        db.commit()

        for entry in SEED_USERS:
            existing = db.query(User).filter(User.email == entry["email"]).first()
            if existing:
                print(f"[skip] {entry['token_role']} '{entry['email']}' already exists with id={existing.id}")
                continue

            user = User(
                username=entry["username"],
                email=entry["email"],
                name=entry["name"],
                role=entry["base_role"],
                password_hash=user_service._hash_password(DEFAULT_PASSWORD),
                is_active=True,
                is_activated=True,
                one_time_password=None,
            )
            db.add(user)
            db.commit()
            db.refresh(user)

            print(f"[create] {entry['token_role']} user '{entry['email']}' created with password '{DEFAULT_PASSWORD}'")

        admin = db.query(User).filter(User.role == "ADMINISTRATOR").first()
        if not admin:
            print("[warn] No administrator found; role tokens were not issued.")
            return

        for dept in DEFAULT_DEPARTMENTS:
            existing_dept = department_service.get_department_by_name(dept["name"])
            if existing_dept:
                print(f"[dept] Department '{dept['name']}' already exists (id={existing_dept.id})")
                continue
            created = department_service.create_department(
                name=dept["name"],
                description=dept["description"],
                created_by=admin.id,
                creator_role="ADMINISTRATOR",
            )
            print(f"[dept] Created department '{created.name}' (id={created.id})")

        for entry in SEED_USERS:
            user = db.query(User).filter(User.email == entry["email"]).first()
            if not user:
                continue

            # Administrator role tokens are disallowed by design; skip cleanly so others still get issued.
            if entry.get("token_role") == "ADMINISTRATOR":
                print(f"[skip] Skipping role token for administrator '{user.email}'")
                continue

            expires_at = datetime.utcnow() + timedelta(days=ROLE_TOKEN_DAYS_VALID)
            token = role_service.issue_role_token(
                user_id=user.id,
                role=entry.get("token_role", "USER"),
                issued_by=admin.id,
                expires_at=expires_at,
                justification="Seed data role grant",
                issuer_role="ADMINISTRATOR",
            )
            print(f"[token] Issued {token.role} token to '{user.email}' valid until {expires_at.date()}")

            # Issue a second token to the Security Officer for testing multiple role tokens
            if entry.get("token_role") == "SECURITY_OFFICER":
                extra_expires = datetime.utcnow() + timedelta(days=ROLE_TOKEN_DAYS_VALID + 15)
                extra_token = role_service.issue_role_token(
                    user_id=user.id,
                    role="AUDITOR",
                    issued_by=admin.id,
                    expires_at=extra_expires,
                    justification="Seed data secondary role token for testing",
                    issuer_role="ADMINISTRATOR",
                )
                print(f"[token] Issued {extra_token.role} token to '{user.email}' valid until {extra_expires.date()}")

        security_officer_entry = next((e for e in SEED_USERS if e["token_role"] == "SECURITY_OFFICER"), None)
        security_officer = (
            db.query(User).filter(User.email == security_officer_entry["email"]).first()
            if security_officer_entry
            else None
        )
        if not security_officer:
            print("[warn] No security officer found; clearances were not issued.")
            return

        for entry in SEED_USERS:
            seeded_user = db.query(User).filter(User.email == entry["email"]).first()
            if not seeded_user:
                continue

            existing_clearance = clearance_service.get_user_clearance(seeded_user.id)
            if existing_clearance:
                print(f"[clearance] Active clearance already exists for '{seeded_user.email}' (id={existing_clearance.id})")
                continue

            defaults = DEFAULT_CLEARANCES.get(entry.get("token_role", "USER"), DEFAULT_CLEARANCES["USER"])
            dept_ids = []
            for dept_name in defaults.get("departments", []):
                dept = department_service.get_department_by_name(dept_name)
                if dept:
                    dept_ids.append(dept.id)
                else:
                    print(f"[warn] Department '{dept_name}' not found; skipping for clearance of '{seeded_user.email}'")

            expires_at = datetime.utcnow() + timedelta(days=CLEARANCE_DAYS_VALID)
            clearance = clearance_service.create_clearance(
                user_id=seeded_user.id,
                clearance_level=defaults["level"],
                authorized_departments=dept_ids,
                expires_at=expires_at,
                issued_by=security_officer.id,
                justification="Seed data clearance",
                issuer_role="SECURITY_OFFICER",
            )
            print(f"[clearance] Issued {clearance.clearance_level} clearance to '{seeded_user.email}' valid until {expires_at.date()}")

            # Seed a second clearance for the Trusted Officer so token selection can be exercised
            if entry.get("token_role") == "TRUSTED_OFFICER":
                extra_depts = []
                for dept_name in ["HR"]:
                    dept = department_service.get_department_by_name(dept_name)
                    if dept:
                        extra_depts.append(dept.id)
                    else:
                        print(f"[warn] Department '{dept_name}' not found; skipping additional clearance for '{seeded_user.email}'")
                if extra_depts:
                    extra_expires = datetime.utcnow() + timedelta(days=CLEARANCE_DAYS_VALID + 15)
                    extra_clearance = clearance_service.create_clearance(
                        user_id=seeded_user.id,
                        clearance_level="CONFIDENTIAL",
                        authorized_departments=extra_depts,
                        expires_at=extra_expires,
                        issued_by=security_officer.id,
                        justification="Seed data secondary clearance",
                        issuer_role="SECURITY_OFFICER",
                    )
                    print(f"[clearance] Issued CONFIDENTIAL clearance to '{seeded_user.email}' valid until {extra_expires.date()}")
    finally:
        db.close()


if __name__ == "__main__":
    seed_users()
