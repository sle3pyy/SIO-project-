"""
File transfer service handling encrypted uploads, downloads, and MLS checks.
"""

import os
import secrets
from datetime import datetime
from typing import Dict, List, Optional, Tuple

from fastapi import UploadFile
from sqlalchemy.orm import Session

from app.models.file_transfer import FileTransfer
from app.models.user import User
from app.services.clearance_service import ClearanceService
from app.utils.roles import get_effective_role


class FileTransferService:
    """Service layer for transfer CRUD and MLS enforcement."""

    def __init__(self, db: Session, storage_dir: str | None = None):
        self.db = db
        self.storage_dir = storage_dir or os.getenv("FILE_STORAGE_PATH", "storage/transfers")
        os.makedirs(self.storage_dir, exist_ok=True)

    # --- Creation ---
    def create_transfer(
        self,
        uploader: User,
        file: UploadFile,
        classification_level: str,
        departments: List[int],
        is_public: bool,
        encrypted_file_keys: Optional[Dict[int, str]],
        expires_at: datetime,
        integrity_hash: Optional[str] = None,
        override_justification: Optional[str] = None,
        clearance=None,
    ) -> FileTransfer:
        """Persist an encrypted file transfer and its MLS labels."""
        if expires_at <= datetime.utcnow():
            raise ValueError("Expiration must be in the future")

        clearance_service = ClearanceService(self.db)
        eff_role = get_effective_role(uploader)
        can_write, reason = clearance_service.can_write_file_with_classification(
            uploader.id,
            classification_level,
            departments,
            user_role=eff_role,
            justification=override_justification,
            clearance=clearance,
        )
        if not can_write:
            raise PermissionError(reason)

        share_token = secrets.token_urlsafe(24)
        filename = os.path.basename(file.filename or "encrypted.bin")
        storage_path = os.path.join(self.storage_dir, f"{share_token}_{filename}")

        file_size = self._save_upload(file, storage_path)

        transfer = FileTransfer(
            uploader_id=uploader.id,
            filename=filename,
            storage_path=storage_path,
            file_size=file_size,
            classification_level=classification_level,
            is_public=is_public,
            share_token=share_token,
            expires_at=expires_at,
            integrity_hash=integrity_hash,
        )
        transfer.set_departments(departments)
        transfer.set_recipient_keys(encrypted_file_keys or {})

        self.db.add(transfer)
        self.db.commit()
        self.db.refresh(transfer)
        return transfer

    # --- Retrieval ---
    def list_user_transfers(self, user_id: int) -> List[FileTransfer]:
        return (
            self.db.query(FileTransfer)
            .filter(FileTransfer.uploader_id == user_id)
            .order_by(FileTransfer.created_at.desc())
            .all()
        )

    def get_transfer(self, transfer_id: int) -> Optional[FileTransfer]:
        return self.db.query(FileTransfer).filter(FileTransfer.id == transfer_id).first()

    # --- Authorization helpers ---
    def ensure_download_allowed(
        self,
        user: User,
        transfer: FileTransfer,
        override_justification: str | None = None,
        clearance=None,
    ) -> Tuple[bool, str]:
        if transfer.expires_at <= datetime.utcnow():
            return False, "Transfer expired"

        eff_role = get_effective_role(user)
        # Apply MLS checks for non-public transfers (including the uploader).
        if not transfer.is_public or transfer.classification_level != "UNCLASSIFIED":
            clearance_service = ClearanceService(self.db)
            can_read, reason = clearance_service.can_read_file_with_classification(
                user.id,
                transfer.classification_level,
                transfer.get_departments(),
                user_role=eff_role,
                justification=override_justification,
                clearance=clearance,
            )
            if not can_read:
                return False, reason

        if transfer.uploader_id == user.id:
            return True, "Owner download permitted"

        if transfer.is_public:
            return True, "Public transfer"

        # Must have encrypted key entry and MLS clearance to read
        recipient_keys = transfer.get_recipient_keys()
        if user.id not in recipient_keys:
            return False, "No encrypted key for this user"

        return True, "Authorized"

    # --- Mutations ---
    def delete_transfer(self, transfer: FileTransfer, requester: User) -> bool:
        if requester.id != transfer.uploader_id and get_effective_role(requester) != "ADMINISTRATOR":
            raise PermissionError("Only the uploader or administrator can delete transfers")

        try:
            self.db.delete(transfer)
            self.db.commit()
        finally:
            # Remove file from storage regardless of DB result best-effort
            if transfer.storage_path and os.path.exists(transfer.storage_path):
                try:
                    os.remove(transfer.storage_path)
                except OSError:
                    pass

        return True

    def increment_download_metrics(self, transfer: FileTransfer) -> None:
        transfer.download_count = (transfer.download_count or 0) + 1
        transfer.last_accessed_at = datetime.utcnow()
        self.db.commit()

    def cleanup_expired_transfers(self) -> int:
        """Delete expired transfers and associated blobs; return count removed."""
        now = datetime.utcnow()
        expired = (
            self.db.query(FileTransfer)
            .filter(FileTransfer.expires_at <= now)
            .all()
        )
        removed = 0
        for transfer in expired:
            if transfer.storage_path and os.path.exists(transfer.storage_path):
                try:
                    os.remove(transfer.storage_path)
                except OSError:
                    pass
            self.db.delete(transfer)
            removed += 1
        if removed:
            self.db.commit()
        return removed

    # --- Internal ---
    def _save_upload(self, upload: UploadFile, dest_path: str) -> int:
        """Stream upload to disk to avoid memory blow-up; return size in bytes."""
        size = 0
        with open(dest_path, "wb") as dest:
            for chunk in iter(lambda: upload.file.read(1024 * 1024), b""):
                dest.write(chunk)
                size += len(chunk)
        upload.file.close()
        return size
