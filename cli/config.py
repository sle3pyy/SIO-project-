"""
Shared configuration for the SecureShare CLI.
"""

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
SESSION_PATH = BASE_DIR / ".secureshare_session.json"
KEYS_DIR = BASE_DIR / "keys"
DEFAULT_BASE_URL = os.getenv("BASE_URL", "https://localhost")
DEFAULT_CA_PATH = (BASE_DIR.parent / "deployment" / "certs" / "ca.crt").resolve()
VERIFY_SSL = os.getenv("VERIFY_SSL", str(DEFAULT_CA_PATH))
