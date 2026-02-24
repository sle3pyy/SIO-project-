"""
Audit service for hash-chain logging and auditor validations.
"""

import base64
import hashlib
import json
from datetime import datetime

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from sqlalchemy.orm import Session

from app.models.audit import AuditLog, AuditValidation
from app.services.keypair_service import KeyPairService


class AuditService:
    """Business logic for audit log operations."""

    def __init__(self, db: Session):
        self.db = db

    def append_event(self, event_type: str, action: str, actor_id: int | None = None, details: dict | None = None) -> AuditLog:
        """
        Append a new audit log entry, chaining it to the previous entry hash.
        """
        prev_entry = self.db.query(AuditLog).order_by(AuditLog.id.desc()).first()
        prev_hash = prev_entry.entry_hash if prev_entry else None
        created_at = datetime.utcnow()
        details_json = json.dumps(details) if details is not None else None

        entry_hash = self._compute_hash(
            event_type=event_type,
            action=action,
            actor_id=actor_id,
            prev_hash=prev_hash,
            details=details_json,
            created_at=created_at,
        )

        entry = AuditLog(
            actor_id=actor_id,
            event_type=event_type,
            action=action,
            details=details_json,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
            created_at=created_at,
        )
        self.db.add(entry)
        self.db.commit()
        self.db.refresh(entry)
        return entry

    def get_full_log(self) -> list[AuditLog]:
        """Return the ordered audit log."""
        return self.db.query(AuditLog).order_by(AuditLog.id.asc()).all()

    def build_log_view(self) -> list[dict]:
        """
        Return log entries with chain validation metadata and attached validations.
        """
        entries = self.get_full_log()
        log_view = []
        expected_prev_hash = None
        for entry in entries:
            computed_hash = self._compute_hash(
                event_type=entry.event_type,
                action=entry.action,
                actor_id=entry.actor_id,
                prev_hash=entry.prev_hash,
                details=entry.details,
                created_at=entry.created_at,
            )
            chain_valid = (
                entry.prev_hash == expected_prev_hash
                and entry.entry_hash == computed_hash
            )
            log_view.append(
                {
                    "id": entry.id,
                    "actor_id": entry.actor_id,
                    "event_type": entry.event_type,
                    "action": entry.action,
                    "details": json.loads(entry.details) if entry.details else None,
                    "prev_hash": entry.prev_hash,
                    "entry_hash": entry.entry_hash,
                    "created_at": entry.created_at.isoformat() if entry.created_at else None,
                    "chain_valid": chain_valid,
                    "validations": [
                        {
                            "id": v.id,
                            "auditor_id": v.auditor_id,
                            "prev_entry_hash": v.prev_entry_hash,
                            "signature": v.signature,
                            "document": v.document,
                            "created_at": v.created_at.isoformat() if v.created_at else None,
                        }
                        for v in entry.validations
                    ],
                }
            )
            expected_prev_hash = entry.entry_hash
        return log_view

    def add_validation(self, log_entry_id: int, auditor_id: int, signature: str, document: str | None = None) -> AuditValidation:
        """
        Attach a verification object to a log entry. The signature must be over the previous entry hash.
        """
        entry = self.db.query(AuditLog).filter(AuditLog.id == log_entry_id).first()
        if not entry:
            raise ValueError("Audit log entry not found")

        prev_hash = entry.prev_hash or ""
        self._verify_auditor_signature(
            auditor_id=auditor_id,
            payload=prev_hash.encode("utf-8"),
            signature_b64=signature,
        )

        validation = AuditValidation(
            audit_log_id=log_entry_id,
            auditor_id=auditor_id,
            prev_entry_hash=prev_hash,
            signature=signature,
            document=document,
            created_at=datetime.utcnow(),
        )
        self.db.add(validation)
        self.db.commit()
        self.db.refresh(validation)
        return validation

    def _compute_hash(
        self,
        event_type: str,
        action: str,
        actor_id: int | None,
        prev_hash: str | None,
        details: str | None,
        created_at: datetime,
    ) -> str:
        """
        Compute SHA-256 over the entry payload to preserve chain integrity.
        """
        payload = "|".join(
            [
                event_type,
                action,
                str(actor_id or ""),
                created_at.isoformat(),
                prev_hash or "",
                details or "",
            ]
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def _verify_auditor_signature(self, auditor_id: int, payload: bytes, signature_b64: str) -> None:
        """
        Verify that the provided signature matches the payload using the auditor's public key.
        Raises ValueError on failure.
        """
        keypair_service = KeyPairService(self.db)
        public_key_pem = keypair_service.get_user_public_key(auditor_id)
        if not public_key_pem:
            raise ValueError("Auditor public key not found")

        try:
            signature = base64.b64decode(signature_b64)
        except Exception as exc:
            raise ValueError("Invalid signature encoding") from exc

        try:
            public_key = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
            public_key.verify(
                signature,
                payload,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                hashes.SHA256(),
            )
        except Exception as exc:
            raise ValueError("Invalid auditor signature") from exc
