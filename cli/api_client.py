"""
Thin API client wrapper that injects auth headers when available.
"""

import json
from typing import Optional

import requests
import jwt

from session_store import SessionStore
from config import VERIFY_SSL
from exceptions import CLIError


class ApiClient:
    """HTTP client for the SecureShare API."""

    def __init__(self, base_url: str, session_store: SessionStore) -> None:
        self.base_url = base_url.rstrip("/")
        self.session_store = session_store

    def _auth_headers(self, extra: Optional[dict] = None) -> dict:
        session = self.session_store.load()
        if not session or not session.get("token"):
            raise CLIError("No stored session token. Run 'login' first.")
        headers = {"Authorization": f"Bearer {session['token']}"}
        # Apply per-session role/clearance overrides when present (looked up from JWT)
        role_override_id = session.get("role_token_override")
        clearance_override_id = session.get("clearance_token_override")
        try:
            payload = jwt.decode(session["token"], options={"verify_signature": False})
            if role_override_id is not None:
                for rt in payload.get("role_tokens") or []:
                    if isinstance(rt, dict) and rt.get("id") == role_override_id:
                        headers["X-Role-Token"] = json.dumps(rt)
                        break
            if clearance_override_id is not None:
                for ct in payload.get("clearance_tokens") or []:
                    if isinstance(ct, dict) and ct.get("id") == clearance_override_id:
                        headers["X-Clearance-Token"] = json.dumps(ct)
                        break
        except Exception:
            pass
        if extra:
            headers.update(extra)
        return headers

    def _handle_error(self, resp, context: str):
        if resp.status_code != 200:
            detail: Optional[str] = resp.text
            try:
                detail = resp.json().get("detail", detail)
            except Exception:
                pass
            raise CLIError(f"{context} failed ({resp.status_code}): {detail}")

    def activate(self, username: str, otp: str) -> dict:
        try:
            resp = requests.post(
                f"{self.base_url}/api/auth/activate",
                json={"username": username, "one_time_password": otp},
                timeout=10,
                verify=VERIFY_SSL,
            )
        except Exception as exc:
            raise CLIError(f"Activation request failed: {exc}")

        self._handle_error(resp, "Activation")
        return resp.json()

    def login(self, email: str, password: str) -> dict:
        try:
            resp = requests.post(
                f"{self.base_url}/api/auth/login",
                json={"email": email, "password": password},
                timeout=10,
                verify=VERIFY_SSL,
            )
        except Exception as exc:
            raise CLIError(f"Login request failed: {exc}")

        self._handle_error(resp, "Login")
        return resp.json()

    def logout(self) -> None:
        session = self.session_store.load()
        if not session or not session.get("token"):
            # Nothing to do server-side; clear local session
            return
        try:
            resp = requests.post(
                f"{self.base_url}/api/auth/logout",
                headers={"Authorization": f"Bearer {session['token']}"},
                timeout=10,
                verify=VERIFY_SSL,
            )
            # Ignore auth errors on logout to allow clearing expired tokens
            if resp.status_code not in (200, 401, 403):
                self._handle_error(resp, "Logout")
        except Exception:
            # Ignore network/auth failures; proceed to clear local session
            return

    def upload_vault(self, payload: dict) -> None:
        try:
            resp = requests.put(
                f"{self.base_url}/api/users/me/vault",
                headers=self._auth_headers(),
                json=payload,
                timeout=10,
                verify=VERIFY_SSL,
            )
        except Exception as exc:
            raise CLIError(f"Vault upload failed: {exc}")

        self._handle_error(resp, "Vault upload")

    def get_vault(self) -> dict:
        try:
            resp = requests.get(
                f"{self.base_url}/api/users/me/vault",
                headers=self._auth_headers(),
                timeout=10,
                verify=VERIFY_SSL,
            )
        except Exception as exc:
            raise CLIError(f"Vault fetch failed: {exc}")
        self._handle_error(resp, "Get vault")
        return resp.json()

    def list_keys(self) -> dict:
        try:
            resp = requests.get(
                f"{self.base_url}/api/users/keys",
                headers=self._auth_headers(),
                timeout=10,
                verify=VERIFY_SSL,
            )
        except Exception as exc:
            raise CLIError(f"List keys failed: {exc}")

        self._handle_error(resp, "List keys")
        return resp.json()

    def get_key(self, user_id: int) -> dict:
        try:
            resp = requests.get(
                f"{self.base_url}/api/users/{user_id}/key",
                headers=self._auth_headers(),
                timeout=10,
                verify=VERIFY_SSL,
            )
        except Exception as exc:
            raise CLIError(f"Get key failed: {exc}")

        self._handle_error(resp, "Get key")
        return resp.json()

    def list_users(self) -> dict:
        try:
            resp = requests.get(
                f"{self.base_url}/api/users",
                headers=self._auth_headers(),
                timeout=10,
                verify=VERIFY_SSL,
            )
        except Exception as exc:
            raise CLIError(f"List users failed: {exc}")

        self._handle_error(resp, "List users")
        return resp.json()

    def create_user(self, username: str, email: str, name: str, role: str) -> dict:
        payload = {"username": username, "email": email, "name": name, "role": role}
        try:
            resp = requests.post(
                f"{self.base_url}/api/users",
                headers=self._auth_headers(),
                json=payload,
                timeout=10,
                verify=VERIFY_SSL,
            )
        except Exception as exc:
            raise CLIError(f"Create user failed: {exc}")

        self._handle_error(resp, "Create user")
        return resp.json()

    def delete_user(self, user_id: int) -> None:
        try:
            resp = requests.delete(
                f"{self.base_url}/api/users/{user_id}",
                headers=self._auth_headers(),
                timeout=10,
                verify=VERIFY_SSL,
            )
        except Exception as exc:
            raise CLIError(f"Delete user failed: {exc}")

        self._handle_error(resp, "Delete user")

    def update_user_info(self, password: str | None = None, name: str | None = None, email: str | None = None) -> dict:
        payload: dict = {}
        if password:
            payload["password"] = password
        if name:
            payload["name"] = name
        if email:
            payload["email"] = email
        if not payload:
            raise CLIError("No fields provided to update.")
        try:
            resp = requests.post(
                f"{self.base_url}/api/user/me/info",
                headers=self._auth_headers(),
                json=payload,
                timeout=10,
                verify=VERIFY_SSL,
            )
        except Exception as exc:
            raise CLIError(f"Update info failed: {exc}")

        self._handle_error(resp, "Update info")
        return resp.json()

    def get_user_info(self) -> dict:
        try:
            resp = requests.get(
                f"{self.base_url}/api/user/me/info",
                headers=self._auth_headers(),
                timeout=10,
                verify=VERIFY_SSL,
            )
        except Exception as exc:
            raise CLIError(f"Get user info failed: {exc}")

        self._handle_error(resp, "Get user info")
        return resp.json()

    def get_user_info(self) -> dict:
        try:
            resp = requests.get(
                f"{self.base_url}/api/user/me/info",
                headers=self._auth_headers(),
                timeout=10,
                verify=VERIFY_SSL,
            )
        except Exception as exc:
            raise CLIError(f"Get user info failed: {exc}")

        self._handle_error(resp, "Get user info")
        return resp.json()

    def update_user_role(self, user_id: int, role: str, expires_at: str | None, justification: str | None) -> dict:
        payload: dict = {"role": role}
        if expires_at:
            payload["expires_at"] = expires_at
        if justification:
            payload["justification"] = justification
        try:
            resp = requests.put(
                f"{self.base_url}/api/users/{user_id}/role",
                headers=self._auth_headers(),
                json=payload,
                timeout=10,
                verify=VERIFY_SSL,
            )
        except Exception as exc:
            raise CLIError(f"Update user role failed: {exc}")

        self._handle_error(resp, "Update user role")
        return resp.json()

    # --- Departments ---
    def create_department(self, name: str, description: str | None) -> dict:
        try:
            resp = requests.post(
                f"{self.base_url}/api/departments/",
                headers=self._auth_headers(),
                json={"name": name, "description": description},
                timeout=10,
                verify=VERIFY_SSL,
            )
        except Exception as exc:
            raise CLIError(f"Create department failed: {exc}")

        self._handle_error(resp, "Create department")
        return resp.json()

    def list_departments(self) -> list[dict]:
        try:
            resp = requests.get(
                f"{self.base_url}/api/departments/",
                headers=self._auth_headers(),
                timeout=10,
                verify=VERIFY_SSL,
            )
        except Exception as exc:
            raise CLIError(f"List departments failed: {exc}")

        self._handle_error(resp, "List departments")
        return resp.json()

    def delete_department(self, dept_id: int) -> None:
        try:
            resp = requests.delete(
                f"{self.base_url}/api/departments/{dept_id}",
                headers=self._auth_headers(),
                timeout=10,
                verify=VERIFY_SSL,
            )
        except Exception as exc:
            raise CLIError(f"Delete department failed: {exc}")

        self._handle_error(resp, "Delete department")

    # --- Transfers ---
    def upload_transfer(self, files: dict, data: dict, clearance_token: str | None = None) -> dict:
        """
        Upload a transfer. Optional clearance_token is sent via header; any
        lingering clearance_token in the data payload is ignored for safety.
        """
        data.pop("clearance_token", None)
        extra_headers = {"X-Clearance-Token": clearance_token} if clearance_token else None
        try:
            resp = requests.post(
                f"{self.base_url}/api/transfers",
                headers=self._auth_headers(extra_headers),
                files=files,
                data=data,
                timeout=60,
                verify=VERIFY_SSL,
            )
        except Exception as exc:
            raise CLIError(f"Upload failed: {exc}")

        self._handle_error(resp, "Upload")
        return resp.json()

    def list_transfers(self, clearance_token: str | None = None) -> list[dict]:
        extra_headers = {"X-Clearance-Token": clearance_token} if clearance_token else None
        try:
            resp = requests.get(
                f"{self.base_url}/api/transfers",
                headers=self._auth_headers(extra_headers),
                timeout=10,
                verify=VERIFY_SSL,
            )
        except Exception as exc:
            raise CLIError(f"List transfers failed: {exc}")

        self._handle_error(resp, "List transfers")
        return resp.json()

    def get_transfer(self, transfer_id: int, clearance_token: str | None = None, override_justification: str | None = None, share_token: str | None = None) -> dict:
        extra_headers = {"X-Clearance-Token": clearance_token} if clearance_token else None
        params: dict = {}
        if override_justification:
            params["override_justification"] = override_justification
        if share_token:
            params["share_token"] = share_token
        try:
            resp = requests.get(
                f"{self.base_url}/api/transfers/{transfer_id}",
                headers=self._auth_headers(extra_headers),
                params=params or None,
                timeout=10,
                verify=VERIFY_SSL,
            )
        except Exception as exc:
            raise CLIError(f"Get transfer failed: {exc}")

        self._handle_error(resp, "Get transfer")
        return resp.json()

    def download_transfer_blob(self, transfer_id: int, clearance_token: str | None = None, override_justification: str | None = None, share_token: str | None = None) -> bytes:
        extra_headers = {"X-Clearance-Token": clearance_token} if clearance_token else None
        params: dict = {}
        if override_justification:
            params["override_justification"] = override_justification
        if share_token:
            params["share_token"] = share_token
        try:
            resp = requests.get(
                f"{self.base_url}/api/download/{transfer_id}",
                headers=self._auth_headers(extra_headers),
                params=params or None,
                timeout=60,
                verify=VERIFY_SSL,
            )
        except Exception as exc:
            raise CLIError(f"Download failed: {exc}")

        self._handle_error(resp, "Download")
        return resp.content

    # --- Audit ---
    def get_audit_log(self) -> list[dict]:
        try:
            resp = requests.get(
                f"{self.base_url}/api/audit/log",
                headers=self._auth_headers(),
                timeout=10,
                verify=VERIFY_SSL,
            )
        except Exception as exc:
            raise CLIError(f"Get audit log failed: {exc}")

        self._handle_error(resp, "Get audit log")
        return resp.json()

    def validate_audit_log(self, log_entry_id: int, signature: str, document: str | None) -> dict:
        payload = {
            "log_entry_id": log_entry_id,
            "signature": signature,
        }
        if document:
            payload["document"] = document

        try:
            resp = requests.put(
                f"{self.base_url}/api/audit/validate",
                headers=self._auth_headers(),
                json=payload,
                timeout=10,
                verify=VERIFY_SSL,
            )
        except Exception as exc:
            raise CLIError(f"Audit validation failed: {exc}")

        self._handle_error(resp, "Audit validation")
        return resp.json()

    # --- Clearance ---
    def issue_clearance(self, user_id: int, level: str, departments: list[int], expires_at: str, justification: str | None) -> dict:
        payload = {
            "clearance_level": level,
            "authorized_departments": departments,
            "expires_at": expires_at,
        }
        if justification:
            payload["justification"] = justification
        
        try:
            resp = requests.put(
                f"{self.base_url}/api/users/{user_id}/clearance",
                headers=self._auth_headers(),
                json=payload,
                timeout=10,
                verify=VERIFY_SSL,
            )
        except Exception as exc:
            raise CLIError(f"Issue clearance failed: {exc}")

        self._handle_error(resp, "Issue clearance")
        return resp.json()

    def get_clearance(self, user_id: int, token_id: int | None = None) -> dict | list[dict]:
        params = {"tokenId": token_id} if token_id is not None else None
        try:
            resp = requests.get(
                f"{self.base_url}/api/users/{user_id}/clearance",
                headers=self._auth_headers(),
                params=params,
                timeout=10,
                verify=VERIFY_SSL,
            )
        except Exception as exc:
            raise CLIError(f"Get clearance failed: {exc}")

        self._handle_error(resp, "Get clearance")
        return resp.json()

    def revoke_clearance(self, user_id: int, token_id: int) -> dict:
        try:
            resp = requests.put(
                f"{self.base_url}/api/users/{user_id}/revoke/{token_id}",
                headers=self._auth_headers(),
                timeout=10,
                verify=VERIFY_SSL,
            )
        except Exception as exc:
            raise CLIError(f"Revoke clearance failed: {exc}")

        self._handle_error(resp, "Revoke clearance")
        return resp.json()
