"""
SecureShare - FastAPI application for secure file transfer
"""

import asyncio
import os

from fastapi import FastAPI

from app.routes.audit import router as audit_router
from app.routes.auth import router as auth_router
from app.routes.departments import router as departments_router
from app.routes.transfers import router as transfers_router
from app.routes.users import router as users_router
from app.services.file_transfer_service import FileTransferService
from app.utils.database import SessionLocal, create_tables

app = FastAPI(
    title="SecureShare API",
    description="Secure file transfer web application with MLS and RBAC",
    version="1.0.0"
)

create_tables()

app.include_router(auth_router)
app.include_router(departments_router)
app.include_router(users_router)
app.include_router(transfers_router)
app.include_router(audit_router)


@app.on_event("startup")
async def start_cleanup_task():
    """Periodically purge expired transfers and their blobs."""

    async def cleanup_loop():
        interval = int(os.getenv("CLEANUP_INTERVAL_SECONDS", "900"))
        while True:
            db = SessionLocal()
            try:
                FileTransferService(db).cleanup_expired_transfers()
            finally:
                db.close()
            await asyncio.sleep(interval)

    asyncio.create_task(cleanup_loop())
