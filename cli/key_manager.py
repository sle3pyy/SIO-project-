"""
Handles key generation and PEM storage.
"""

import base64
import os
from pathlib import Path
from typing import Optional

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from config import KEYS_DIR


class KeyManager:
    """Key management utilities for the CLI."""

    def __init__(self, keys_dir: Path = KEYS_DIR) -> None:
        self.keys_dir = keys_dir

    @staticmethod
    def _subdir_for_user(base: Path, username: Optional[str]) -> Path:
        if not username:
            return base
        safe = "".join(c if c.isalnum() or c in ("-", "_", ".") else "_" for c in username.strip())
        return base / safe

    @staticmethod
    def _derive_key(password: str, salt: bytes) -> bytes:
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=200_000,
        )
        return kdf.derive(password.encode("utf-8"))

    def _encrypt_private_key(self, private_pem: bytes, password: str) -> tuple[str, str]:
        salt = os.urandom(16)
        aes_key = self._derive_key(password, salt)
        nonce = os.urandom(12)
        aesgcm = AESGCM(aes_key)
        ciphertext = aesgcm.encrypt(nonce, private_pem, None)
        blob = base64.b64encode(nonce + ciphertext).decode("utf-8")
        salt_b64 = base64.b64encode(salt).decode("utf-8")
        return blob, salt_b64

    def generate(self, password: str, username: Optional[str] = None) -> tuple[Path, Path]:
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=4096)

        public_pem = private_key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")

        private_pem = private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )

        target_dir = self._subdir_for_user(self.keys_dir, username)
        target_dir.mkdir(parents=True, exist_ok=True)
        public_path = target_dir / "public_key.pem"
        private_path = target_dir / "private_key.pem"

        public_path.write_text(public_pem)
        private_path.write_bytes(
            private_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.BestAvailableEncryption(password.encode()),
            )
        )
        try:
            os.chmod(private_path, 0o600)
        except OSError:
            pass

        return public_path, private_path

    def build_payload_from_pems(
        self,
        password: str,
        directory: Optional[Path] = None,
        username: Optional[str] = None,
    ) -> dict:
        base_dir = directory or self.keys_dir
        key_dir = self._subdir_for_user(base_dir, username)
        public_path = key_dir / "public_key.pem"
        private_path = key_dir / "private_key.pem"
        if not public_path.exists() or not private_path.exists():
            raise SystemExit(f"Missing PEM files in {key_dir} (expected public_key.pem and private_key.pem)")

        public_pem = public_path.read_text()
        try:
            private_key = serialization.load_pem_private_key(private_path.read_bytes(), password.encode())
        except Exception as exc:
            raise SystemExit(f"Failed to load private_key.pem: {exc}")

        private_pem = private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )

        encrypted_private_key, key_salt = self._encrypt_private_key(private_pem, password)
        return {
            "public_key_pem": public_pem,
            "encrypted_private_key": encrypted_private_key,
            "key_salt": key_salt,
            "key_algorithm": "RSA-4096",
            "encryption": "PBKDF2-SHA256 + AESGCM",
        }
