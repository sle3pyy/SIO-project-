#!/bin/sh
set -e

echo "[entrypoint] Applying database migrations (create tables)"
python - <<'PYCODE'
from app.utils.database import create_tables
import app.models.user, app.models.clearance, app.models.department, app.models.role_token, app.models.audit, app.models.user_keypair  # noqa: F401
create_tables()
print("[entrypoint] Tables ensured")
PYCODE

echo "[entrypoint] Seeding users via populate_db.py"
python deployment/db-start/populate_db.py || echo "[entrypoint] Seed script failed; continuing startup"

echo "[entrypoint] Starting uvicorn"
exec uvicorn app.main:app --host 0.0.0.0 --port 8000
