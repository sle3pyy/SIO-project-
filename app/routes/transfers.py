"""
File transfer routes implementing the specification endpoints.
"""

import json
import os
from datetime import datetime
from typing import List, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, Query, status
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.models.file_transfer import FileTransfer
from app.services.audit_service import AuditService
from app.services.file_transfer_service import FileTransferService
from app.utils.database import get_db
from app.utils.rbac import get_current_user
from app.utils.roles import get_effective_role
from app.shcemas.file_schemas import FileTransferResponse, SecurityLevel

router = APIRouter(prefix="/api", tags=["file-transfers"])


def _parse_departments(raw: str) -> List[int]:
    try:
        data = json.loads(raw)
        if not isinstance(data, list):
            raise ValueError
        return [int(d) for d in data]
    except (TypeError, ValueError):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid departments; expected JSON array of integers",
        )


def _parse_encrypted_keys(raw: Optional[str]) -> Optional[dict]:
    if not raw:
        return None
    try:
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError
        return {int(k): v for k, v in data.items()}
    except (ValueError, AttributeError):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid encrypted_file_keys; expected JSON object of {user_id: key}",
        )


def _serialize_transfer(transfer: FileTransfer, current_user_id: Optional[int] = None) -> FileTransferResponse:
    # Never return any key material for public shares
    recipient_keys = {} if transfer.is_public else transfer.get_recipient_keys()
    if current_user_id and current_user_id != transfer.uploader_id:
        # Only expose caller's key when they are not the uploader
        user_key = recipient_keys.get(current_user_id)
        recipient_keys = {current_user_id: user_key} if user_key else {}

    return FileTransferResponse(
        id=transfer.id,
        uploader_id=transfer.uploader_id,
        filename=transfer.filename,
        file_size=transfer.file_size,
        classification_level=transfer.classification_level,
        departments=transfer.get_departments(),
        is_public=transfer.is_public,
        share_token=transfer.share_token,
        encrypted_file_keys=recipient_keys or None,
        expires_at=transfer.expires_at,
        created_at=transfer.created_at,
        last_accessed_at=transfer.last_accessed_at,
        download_count=transfer.download_count or 0,
        integrity_hash=transfer.integrity_hash,
    )


@router.post("/transfers", response_model=FileTransferResponse)
async def upload_transfer(
    file: UploadFile = File(...),
    classification_level: SecurityLevel = Form(...),
    departments: str = Form("[]"),
    is_public: bool = Form(False),
    encrypted_file_keys: Optional[str] = Form(None),
    expires_at: str = Form(...),
    integrity_hash: Optional[str] = Form(None),
    override_justification: Optional[str] = Form(None),
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    """Uploads an encrypted file and its metadata."""
    service = FileTransferService(db)
    audit = AuditService(db)

    try:
        expires_dt = datetime.fromisoformat(expires_at)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid expires_at format; use ISO 8601"
        )
    if expires_dt <= datetime.utcnow():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="expires_at must be in the future"
        )

    # Basic file size cap (default 50MB) to guard against oversized uploads
    max_bytes = int(os.getenv("MAX_UPLOAD_BYTES", str(50 * 1024 * 1024)))
    try:
        current_pos = file.file.tell()
        file.file.seek(0, os.SEEK_END)
        size = file.file.tell()
        file.file.seek(current_pos, os.SEEK_SET)
    except Exception:
        size = None
    if size is not None and size > max_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File exceeds max size of {max_bytes} bytes",
        )

    parsed_departments = _parse_departments(departments)
    parsed_keys = _parse_encrypted_keys(encrypted_file_keys)
    if is_public and parsed_keys:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="encrypted_file_keys must be empty for public transfers",
        )

    try:
        transfer = service.create_transfer(
            uploader=current_user,
            file=file,
            classification_level=classification_level.value,
            departments=parsed_departments,
            is_public=is_public,
            encrypted_file_keys=parsed_keys,
            expires_at=expires_dt,
            integrity_hash=integrity_hash,
            override_justification=override_justification,
            clearance=getattr(current_user, "current_clearance", None),
        )
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    except Exception:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Upload failed")

    audit.append_event(
        event_type="FILE_TRANSFER",
        action="UPLOAD",
        actor_id=current_user.id,
        details={
            "transfer_id": transfer.id,
            "filename": transfer.filename,
            "classification": transfer.classification_level,
            "departments": transfer.get_departments(),
            "is_public": transfer.is_public,
        },
    )

    return _serialize_transfer(transfer, current_user.id)


@router.get("/transfers", response_model=List[FileTransferResponse])
async def list_my_transfers(
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    """Lists existing transfers created by the user."""
    service = FileTransferService(db)
    transfers = service.list_user_transfers(current_user.id)
    return [_serialize_transfer(t, current_user.id) for t in transfers]


@router.get("/transfers/{transferId}", response_model=FileTransferResponse)
async def get_transfer_metadata(
    transferId: int,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
    override_justification: Optional[str] = Query(None),
    share_token: Optional[str] = Query(None),
):
    """Retrieves transfer metadata and the user's encrypted File Key."""
    service = FileTransferService(db)
    transfer = service.get_transfer(transferId)
    if not transfer:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Transfer not found")

    # Require unguessable share token for non-owner/non-admin
    if current_user.id != transfer.uploader_id and get_effective_role(current_user) != "ADMINISTRATOR":
        if not share_token or share_token != transfer.share_token:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Valid share token required")

    allowed, reason = service.ensure_download_allowed(
        current_user,
        transfer,
        override_justification,
        clearance=getattr(current_user, "current_clearance", None),
    )
    if not allowed:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=reason)

    return _serialize_transfer(transfer, current_user.id)


@router.delete("/transfers/{transferId}")
async def delete_transfer(
    transferId: int,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
):
    """Delete transfer metadata and data."""
    service = FileTransferService(db)
    audit = AuditService(db)
    transfer = service.get_transfer(transferId)
    if not transfer:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Transfer not found")

    try:
        service.delete_transfer(transfer, current_user)
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))

    audit.append_event(
        event_type="FILE_TRANSFER",
        action="DELETE",
        actor_id=current_user.id,
        details={"transfer_id": transferId},
    )
    return {"message": "Transfer deleted"}


@router.get("/download/{transferId}")
async def download_transfer(
    transferId: int,
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user),
    override_justification: Optional[str] = Query(None),
    share_token: Optional[str] = Query(None),
):
    """Downloads the raw encrypted file blob."""
    service = FileTransferService(db)
    audit = AuditService(db)
    transfer = service.get_transfer(transferId)

    if not transfer:
        audit.append_event(
            event_type="FILE_TRANSFER",
            action="DOWNLOAD_DENY",
            actor_id=current_user.id,
            details={"transfer_id": transferId, "reason": "not_found"},
        )
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Transfer not found")

    # Require unguessable share token for non-owner/non-admin
    if current_user.id != transfer.uploader_id and get_effective_role(current_user) != "ADMINISTRATOR":
        if not share_token or share_token != transfer.share_token:
            audit.append_event(
                event_type="FILE_TRANSFER",
                action="DOWNLOAD_DENY",
                actor_id=current_user.id,
                details={"transfer_id": transferId, "reason": "missing_or_invalid_share_token"},
            )
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Valid share token required")

    allowed, reason = service.ensure_download_allowed(
        current_user,
        transfer,
        override_justification,
        clearance=getattr(current_user, "current_clearance", None),
    )
    if not allowed:
        audit.append_event(
            event_type="FILE_TRANSFER",
            action="DOWNLOAD_DENY",
            actor_id=current_user.id,
            details={"transfer_id": transferId, "reason": reason},
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=reason)

    if not transfer.storage_path or not _file_exists(transfer.storage_path):
        audit.append_event(
            event_type="FILE_TRANSFER",
            action="DOWNLOAD_DENY",
            actor_id=current_user.id,
            details={"transfer_id": transferId, "reason": "blob_missing"},
        )
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File blob missing")

    service.increment_download_metrics(transfer)

    audit.append_event(
        event_type="FILE_TRANSFER",
        action="DOWNLOAD",
        actor_id=current_user.id,
        details={
            "transfer_id": transferId,
            "override_justification": override_justification,
        },
    )

    return FileResponse(
        path=transfer.storage_path,
        media_type="application/octet-stream",
        filename=transfer.filename,
    )


def _file_exists(path: str) -> bool:
    try:
        return os.path.exists(path)
    except Exception:
        return False
