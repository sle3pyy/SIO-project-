"""
Role token service for issuing, validating, and revoking signed role assignments.
"""

from datetime import datetime, timedelta
import json
from sqlalchemy.orm import Session
from app.models.user import User
from app.models.role_token import RoleToken, RoleRevocation
from app.utils.signing import SigningKeyError, sign_payload, verify_signature
from datetime import datetime


class RoleService:
    """Service to manage role tokens and revocations."""

    # Role privilege hierarchy (higher number = more privileged)
    ROLE_PRIVILEGE = {
        "ADMINISTRATOR": 100,
        "SECURITY_OFFICER": 80,
        "TRUSTED_OFFICER": 60,
        "AUDITOR": 40,
        "USER": 20,
    }

    def __init__(self, db: Session):
        self.db = db

    def _sort_by_privilege(self, tokens: list[RoleToken]) -> list[RoleToken]:
        """Sort role tokens by privilege level (highest first), then by expiry."""
        return sorted(
            tokens,
            key=lambda t: (-self.ROLE_PRIVILEGE.get(t.role, 0), t.expires_at),
            reverse=False  # We want highest privilege first, so negate the privilege
        )

    def issue_role_token(
        self,
        user_id: int,
        role: str,
        issued_by: int,
        expires_at: datetime | None = None,
        justification: str | None = None,
        issuer_role: str | None = None,
    ) -> RoleToken:
        """
        Issue a signed, time-limited role token. Follows guideline that roles are objects.
        """
        target = self.db.query(User).filter(User.id == user_id).first()
        issuer = self.db.query(User).filter(User.id == issued_by).first()

        if not target or not issuer:
            raise ValueError("User or issuer not found")

        # Prevent any additional role tokens for the bootstrap administrator
        if target.role == "ADMINISTRATOR":
            raise ValueError("Administrator cannot be assigned role tokens")

        effective_role = issuer_role or (issuer.role if issuer else None)

        if role == "ADMINISTRATOR":
            raise ValueError("Administrator role tokens cannot be issued")

        if role == "SECURITY_OFFICER" and effective_role != "ADMINISTRATOR":
            raise ValueError("Only Administrator can appoint Security Officers")

        if role == "TRUSTED_OFFICER" and effective_role not in ("SECURITY_OFFICER", "ADMINISTRATOR"):
            raise ValueError("Only Security Officers or Administrators can appoint Trusted Officers")

        expires_at = expires_at or (datetime.utcnow() + timedelta(days=30))
        signature = self._sign_role_token(user_id, role, issued_by, expires_at, justification)

        token = RoleToken(
            user_id=user_id,
            role=role,
            issued_by=issued_by,
            expires_at=expires_at,
            token_signature=signature,
            justification=justification,
            is_active=True,
        )
        self.db.add(token)
        self.db.commit()
        self.db.refresh(token)
        return token

    def serialize_role_token(self, token: RoleToken) -> dict:
        """Return a dict payload suitable for clients to present per request."""
        return {
            "id": token.id,
            "user_id": token.user_id,
            "role": token.role,
            "issued_by": token.issued_by,
            "expires_at": token.expires_at.isoformat(),
            "justification": token.justification,
            "token_signature": token.token_signature,
        }

    def validate_role_token(self, token_payload: str | dict, user_id: int) -> RoleToken | None:
        """
        Validate a presented role token payload against signature, expiry, revocation, and ownership.
        Expected fields: id, user_id, role, issued_by, expires_at, token_signature.
        """

        try:
            data = json.loads(token_payload) if isinstance(token_payload, str) else token_payload
        except Exception:
            return None

        required = {"id", "user_id", "role", "issued_by", "expires_at", "token_signature"}
        if not all(k in data for k in required):
            return None

        try:
            token_id = int(data["id"])
            uid = int(data["user_id"])
            issued_by = int(data["issued_by"])
            expires_at = datetime.fromisoformat(data["expires_at"])
        except Exception:
            return None

        if uid != user_id:
            return None

        payload_bytes = self._payload_bytes(uid, data["role"], issued_by, expires_at, data.get("justification"))
        if not verify_signature(payload_bytes, data["token_signature"]):
            return None

        # Cross-check DB for revocation/active state
        token = self.db.query(RoleToken).filter(RoleToken.id == token_id).first()
        if not token or token.user_id != user_id:
            return None
        now = datetime.utcnow()
        if not token.is_active or token.expires_at <= now:
            return None
        if self._has_revocation(token.id):
            token.is_active = False
            self.db.commit()
            return None
        return token

    def revoke_role_token(self, token_id: int, revoked_by: int, reason: str | None = None, revoker_role: str | None = None) -> bool:
        """Revoke a role token with a revocation object."""
        token = self.db.query(RoleToken).filter(RoleToken.id == token_id, RoleToken.is_active == True).first()
        if not token:
            return False

        revoker = self.db.query(User).filter(User.id == revoked_by).first()
        if not revoker:
            raise ValueError("Revoker not found")

        effective_role = revoker_role or (revoker.role if revoker else None)

        if token.role == "SECURITY_OFFICER" and effective_role != "ADMINISTRATOR":
            raise ValueError("Only Administrator can revoke Security Officer role tokens")

        if token.role == "TRUSTED_OFFICER" and effective_role not in ("SECURITY_OFFICER", "ADMINISTRATOR"):
            raise ValueError("Only Security Officers or Administrators can revoke Trusted Officer role tokens")

        token.is_active = False
        revocation = RoleRevocation(
            role_token_id=token_id,
            revoked_by=revoked_by,
            reason=reason,
        )
        self.db.add(revocation)
        self.db.commit()
        return True

    def get_active_role_token(self, user_id: int) -> RoleToken | None:
        """Return the highest-privilege active, non-expired role token for a user."""
        active_tokens = self.get_active_role_tokens(user_id)
        return active_tokens[0] if active_tokens else None

    def get_active_role_tokens(self, user_id: int) -> list[RoleToken]:
        """
        Return all active, non-expired, non-revoked role tokens for a user.
        Sorted by privilege level (highest first) so most privileged role is default.
        """
        now = datetime.utcnow()
        tokens = (
            self.db.query(RoleToken)
            .filter(
                RoleToken.user_id == user_id,
                RoleToken.is_active == True,
                RoleToken.expires_at > now,
            )
            .all()
        )
        active: list[RoleToken] = []
        for token in tokens:
            if self._has_revocation(token.id):
                continue
            if not self.verify_signature(token):
                continue
            active.append(token)
        # Sort by privilege level (highest first)
        return self._sort_by_privilege(active)

    def get_latest_role_token(self, user_id: int) -> RoleToken | None:
        """Return the most recently issued role token for a user, regardless of state or expiry."""
        return (
            self.db.query(RoleToken)
            .filter(RoleToken.user_id == user_id)
            .order_by(RoleToken.issued_at.desc())
            .first()
        )

    def verify_signature(self, token: RoleToken) -> bool:
        """Verify the stored signature against the system signing key."""
        payload = self._payload_bytes(
            token.user_id, token.role, token.issued_by, token.expires_at, token.justification
        )
        return verify_signature(payload, token.token_signature)

    def _has_revocation(self, token_id: int) -> bool:
        """Return True if a revocation exists for the given role token."""
        return (
            self.db.query(RoleRevocation)
            .filter(RoleRevocation.role_token_id == token_id)
            .first()
            is not None
        )

    def serialize_role_token(self, token: RoleToken) -> dict:
        """Return a dict payload suitable for clients to present per request."""
        return {
            "id": token.id,
            "user_id": token.user_id,
            "role": token.role,
            "issued_by": token.issued_by,
            "expires_at": token.expires_at.isoformat(),
            "justification": token.justification,
            "token_signature": token.token_signature,
        }

    def _sign_role_token(self, user_id: int, role: str, issued_by: int, expires_at: datetime, justification: str | None) -> str:
        """
        Sign the role token payload with the system signing key.
        """
        payload = self._payload_bytes(user_id, role, issued_by, expires_at, justification)
        try:
            return sign_payload(payload)
        except SigningKeyError as exc:
            raise ValueError(f"Signing keys are not configured: {exc}") from exc

    @staticmethod
    def _payload_bytes(user_id: int, role: str, issued_by: int, expires_at: datetime, justification: str | None) -> bytes:
        """Serialize role token payload to bytes for signing/verification."""
        return json.dumps(
            {
                "user_id": user_id,
                "role": role,
                "issued_by": issued_by,
                "expires_at": expires_at.isoformat(),
                "justification": justification,
            },
            sort_keys=True,
        ).encode("utf-8")
