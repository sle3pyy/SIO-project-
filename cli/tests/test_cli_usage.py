"""
Focused tests for Trusted Officer MLS bypass handling in the scriptable CLI.

These tests stub the ApiClient to avoid network calls and assert that
clearance-token selection and override justification are forwarded during
uploads.
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

# Ensure CLI modules are importable when tests are run from repo root
CLI_ROOT = Path(__file__).resolve().parents[1]
if str(CLI_ROOT) not in sys.path:
    sys.path.insert(0, str(CLI_ROOT))

import scriptable_secureshare_cli as cli  # noqa: E402
from session_store import SessionStore  # noqa: E402


class DummyApiClient:
    """Minimal ApiClient stub to capture calls from the CLI."""

    def __init__(self):
        self.base_url = "https://dummy"
        self.login_called = False
        self.upload_calls = []
        self.clearance_get_calls = 0
        self.last_clearance_token = None
        self.last_share_fragment = ""
        self.get_transfer_meta = {
            "id": 99,
            "filename": "file.bin",
            "is_public": False,
            "encrypted_file_keys": {"3": "dummykey"},
        }
        self.download_blob = b""
        self.download_calls = 0

    # Auth
    def login(self, email, password):
        self.login_called = True
        return {
            "access_token": "dummy-token",
            "user_id": 3,
            "email": email,
        }

    # Clearance
    def get_clearance(self, user_id, token_id=None):
        self.clearance_get_calls += 1
        return {
            "id": token_id or 1,
            "user_id": user_id,
            "clearance_level": "SECRET",
            "authorized_departments": [1, 2],
            "expires_at": "2099-01-01T00:00:00Z",
            "token_signature": "sig",
        }

    # Transfers
    def upload_transfer(self, files, data, clearance_token=None):
        self.upload_calls.append((files, data))
        self.last_clearance_token = clearance_token
        # Save the public-share fragment for downstream assertions if needed
        return {
            "id": 42,
            "filename": list(files.values())[0][0],
            "classification_level": data.get("classification_level"),
            "expires_at": data.get("expires_at"),
            "is_public": data.get("is_public") == "true",
        }

    def get_transfer(self, transfer_id, clearance_token=None):
        return self.get_transfer_meta

    def download_transfer_blob(self, transfer_id, clearance_token=None):
        self.download_calls += 1
        self.last_clearance_token = clearance_token
        return self.download_blob


class TempSessionStore(SessionStore):
    """Session store that writes into a temp directory."""

    def __init__(self, path: Path):
        super().__init__(path=path)


class TrustedOfficerBypassTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmpdir.cleanup)
        self.tmp_path = Path(self.tmpdir.name)
        self.session_path = self.tmp_path / "session.json"
        self.keys_dir = self.tmp_path / "keys"
        self.dummy = DummyApiClient()

    def _patch_env(self):
        """Patch ApiClient and SessionStore within scriptable CLI for isolation."""

        def session_factory():
            return TempSessionStore(self.session_path)

        patches = [
            patch("scriptable_secureshare_cli.ApiClient", lambda base_url, session_store: self.dummy),
            patch("scriptable_secureshare_cli.SessionStore", side_effect=session_factory),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def _run_cli(self, argv):
        with patch.object(sys, "argv", ["cli"] + argv):
            cli.main()

    def test_trusted_officer_upload_sends_override_and_clearance_token(self):
        """Upload should forward override justification and selected clearance token."""
        self._patch_env()
        sample_file = self.tmp_path / "override.txt"
        sample_file.write_text("bypass")

        # Login to establish session (user_id is needed for clearance lookup)
        self._run_cli(["--keys-dir", str(self.keys_dir), "login", "--email", "trusted@example.com", "--password", "Passw0rd!"])

        # Public upload (no recipient keys required) with explicit clearance token id and justification
        self._run_cli([
            "--keys-dir", str(self.keys_dir),
            "upload-file",
            "--file", str(sample_file),
            "--classification", "UNCLASSIFIED",
            "--public",
            "--override-justification", "emergency override",
            "--clearance-token-id", "7",
        ])

        self.assertEqual(self.dummy.clearance_get_calls, 1, "Clearance lookup not invoked")
        self.assertIsNotNone(self.dummy.last_clearance_token, "Clearance token not passed to upload")
        self.assertIn('"id": 7', self.dummy.last_clearance_token)
        self.assertEqual(len(self.dummy.upload_calls), 1, "Upload API not called")
        _, data = self.dummy.upload_calls[0]
        self.assertEqual(data.get("override_justification"), "emergency override")
        self.assertEqual(data.get("is_public"), "true")

    def test_trusted_officer_download_uses_selected_clearance_token(self):
        """Download metadata/blob should forward the selected clearance token."""
        self._patch_env()

        # Prepare session and dummy encrypted blob so decrypt flow can proceed
        self._run_cli(["--keys-dir", str(self.keys_dir), "login", "--email", "trusted@example.com", "--password", "Passw0rd!"])

        # Place dummy key material for private download decrypt path
        user_dir = self.keys_dir / "trusted_example.com"
        user_dir.mkdir(parents=True, exist_ok=True)
        (user_dir / "private_key.pem").write_bytes(b"dummy")  # we won't actually decrypt in this stub

        # Patch the encrypted blob to allow AES path to be exercised minimally
        # (nonce + ciphertext); decryption isn't performed against dummy key here.
        self.dummy.download_blob = b"\x00" * 12 + b"\x01"

        with patch("scriptable_secureshare_cli.serialization.load_pem_private_key", autospec=True) as load_key:
            fake_key = load_key.return_value
            fake_key.decrypt.return_value = b"\x00" * 32  # file key for AES

            with patch("scriptable_secureshare_cli.AESGCM", autospec=True) as aes_cls:
                aes_instance = aes_cls.return_value
                aes_instance.decrypt.return_value = b"plaintext"

                self._run_cli([
                    "--keys-dir", str(self.keys_dir),
                    "download-file",
                    "99",
                    "--password", "Passw0rd!",
                    "--clearance-token-id", "5",
                    "--output", str(self.tmp_path / "out.txt"),
                ])

        self.assertEqual(self.dummy.clearance_get_calls, 1, "Clearance lookup not invoked for download")
        self.assertIsNotNone(self.dummy.last_clearance_token, "Clearance token not passed to download")
        self.assertIn('"id": 5', self.dummy.last_clearance_token)
        self.assertEqual(self.dummy.download_calls, 1, "Download API not called")


if __name__ == "__main__":
    unittest.main()
