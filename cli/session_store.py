"""
Session storage helper for persisting the auth token locally.
"""

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from config import SESSION_PATH


@dataclass
class SessionStore:
    """Tiny JSON-backed session file for persisting an auth token."""

    path: Path = SESSION_PATH

    def save(self, token: str, email: str, user_id: int, role_token_override=None, clearance_token_override=None) -> None:
        data = {
            "token": token,
            "email": email,
            "user_id": user_id,
            "saved_at": datetime.now(timezone.utc).isoformat(),
        }
        if role_token_override is not None:
            data["role_token_override"] = role_token_override
        if clearance_token_override is not None:
            data["clearance_token_override"] = clearance_token_override
        self.path.write_text(json.dumps(data, indent=2))

    def load(self) -> Optional[dict]:
        if not self.path.exists():
            return None
        try:
            return json.loads(self.path.read_text())
        except Exception:
            return None

    def update_role_token_override(self, role_token_id) -> None:
        """Persist or clear a selected role token id for use in headers."""
        data = self.load() or {}
        if not data:
            return
        if role_token_id is None:
            data.pop("role_token_override", None)
        else:
            data["role_token_override"] = role_token_id
        self.path.write_text(json.dumps(data, indent=2))

    def update_clearance_token_override(self, clearance_id) -> None:
        """Persist or clear a selected clearance token id for use in headers."""
        data = self.load() or {}
        if not data:
            return
        if clearance_id is None:
            data.pop("clearance_token_override", None)
        else:
            data["clearance_token_override"] = clearance_id
        self.path.write_text(json.dumps(data, indent=2))

    def clear(self) -> None:
        if self.path.exists():
            self.path.unlink()
