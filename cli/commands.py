"""
Command handlers for the SecureShare CLI.
"""

import base64
import json
import os
from datetime import datetime, timedelta
from getpass import getpass
from pathlib import Path

import jwt
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn
from rich.table import Table

from api_client import ApiClient
from config import KEYS_DIR, SESSION_PATH
from crypto import (
    CipherMode,
    decrypt_file,
    encrypt_file,
    generate_file_key,
    get_cipher_display_name,
    parse_cipher_choice,
)
from key_manager import KeyManager
from session_store import SessionStore
from exceptions import CLIError
from theme import (
    console, 
    print_success, 
    print_error, 
    print_warning, 
    print_info,
    print_header,
    create_table,
    create_panel,
    format_role,
    format_classification,
    get_prompt,
    confirm,
)


class CommandHandler:
    """Dispatches individual CLI commands."""

    def __init__(self, session_store: SessionStore, key_manager: KeyManager, client: ApiClient) -> None:
        self.session_store = session_store
        self.key_manager = key_manager
        self.client = client

    # --- Internal helpers ---
    def _resolve_user_identifier(self, identifier: str) -> int:
        """Accepts numeric id or username/email; returns numeric user id."""
        identifier = identifier.strip()
        if identifier.isdigit():
            return int(identifier)
        try:
            users = self.client.list_users()
        except CLIError as exc:
            raise CLIError(f"Cannot resolve user '{identifier}' without list permission: {exc}")
        match = next((u for u in users if u.get("username") == identifier or u.get("email") == identifier), None)
        if match and "id" in match:
            return int(match["id"])

        # Fallback: search public keys map if available
        try:
            keys = self.client.list_keys()
            for uid, info in keys.items():
                if isinstance(info, dict) and info.get("username") == identifier:
                    return int(uid)
        except Exception:
            pass

        raise CLIError(f"User '{identifier}' not found")

    def _format_departments(self, dept_ids) -> str:
        """Return comma-separated department identifiers (no lookup)."""
        if not dept_ids:
            return "-"
        return ", ".join(str(d) for d in dept_ids)

    def _current_role(self) -> str | None:
        """Return current effective role from session payload if available."""
        session = self.session_store.load() or {}
        # Prefer stored override id, then role token from JWT, then base_role.
        override_id = session.get("role_token_override")
        token = session.get("token", "")
        try:
            payload = jwt.decode(token, options={"verify_signature": False})
            if override_id is not None:
                for rt in payload.get("role_tokens") or []:
                    if isinstance(rt, dict) and rt.get("id") == override_id:
                        return rt.get("role")
            role_tokens = payload.get("role_tokens") or []
            if role_tokens and isinstance(role_tokens[0], dict):
                return role_tokens[0].get("role")
            return payload.get("base_role")
        except Exception:
            return None

    def activate(self, username: str, otp: str | None, password: str | None, key_dir: Path | None) -> None:
        """
        Activate account via OTP, set password, generate keypair, upload vault, and store session token.
        """
        username = username.strip()
        otp = otp or getpass("One-time password: ")
        # Backend activation uses OTP as initial password
        password = password or otp
        if not otp:
            raise CLIError("OTP is required.")

        with console.status("[info]Activating account...[/info]", spinner="dots"):
            # Activate account server-side (sets credentials)
            activation_resp = self.client.activate(username, otp)
            email_for_login = activation_resp.get("email") or username

        # Generate keypair and build vault payload using the chosen password
        print_info("Generating encryption keys...")
        key_manager = KeyManager(key_dir or KEYS_DIR)
        key_label = email_for_login
        public_path, private_path = key_manager.generate(password, key_label)
        
        with console.status("[info]Uploading encrypted vault...[/info]", spinner="dots"):
            payload = key_manager.build_payload_from_pems(password, key_dir or KEYS_DIR, username=key_label)
            self.client.upload_vault(payload)
        
        print_success(f"Keys stored at {public_path.parent}")
        print_success("Vault uploaded successfully")

        # Immediately log in and persist session
        with console.status("[info]Logging in...[/info]", spinner="dots"):
            login_resp = self.client.login(email_for_login, password)
        
        token = login_resp.get("access_token")
        if token:
            # Decode tokens from JWT (response no longer carries them directly)
            self.session_store.save(
                token=token,
                email=email_for_login,
                user_id=login_resp.get("user_id", 0),
            )
            print_success(f"Logged in as {email_for_login}")
        else:
            print_warning("Activation succeeded but login token missing; run 'login' manually.")

    def login(self, email: str | None, password: str | None) -> None:
        email = email or get_prompt("Email")
        password = password or getpass("Password: ")
        if not email or not password:
            raise CLIError("Email and password are required.")

        try:
            with console.status("[info]Authenticating...[/info]", spinner="dots"):
                data = self.client.login(email, password)
        except CLIError as e:
            if "not activated" in str(e).lower():
                # --- Automatic Activation Flow ---
                print_warning("\nAccount not activated. Starting initialization...")
                print_info(f"Use '{password}' as your One-Time Password to activate.")
                
                # 1. Activate (Server sets password = OTP)
                with console.status("[info]Activating account...[/info]", spinner="dots"):
                    self.client.activate(email, password)
                
                # 2. Prompt for NEW secure password
                print_success("Activation successful.")
                while True:
                    new_pass = getpass("Choose a NEW secure password: ")
                    confirm_pass = getpass("Confirm new password: ")
                    if new_pass and new_pass == confirm_pass:
                        break
                    print_error("Passwords do not match or are empty.")
                
                # 3. Generate Keys with NEW password
                print_info("Generating secure keys locally...")
                self.key_manager.generate(new_pass, email)
                
                # 4. Login with OTP (temp) to upload vault and change password
                with console.status("[info]Logging in temporarily...[/info]", spinner="dots"):
                    temp_login = self.client.login(email, password) # password is still OTP on server
                token = temp_login.get("access_token")
                self.session_store.save(
                    token=token,
                    email=email,
                    user_id=temp_login.get("user_id", 0),
                )
                
                # 5. Update Password on Server
                with console.status("[info]Updating password on server...[/info]", spinner="dots"):
                    self.client.update_user_info(new_pass)
                
                # 6. Upload Vault (Encrypted with NEW password)
                with console.status("[info]Uploading encrypted key vault...[/info]", spinner="dots"):
                    payload = self.key_manager.build_payload_from_pems(new_pass, KEYS_DIR, username=email)
                    self.client.upload_vault(payload)
                
                # 7. Re-login with NEW password to refresh token/session
                print_success("Setup complete! Logging you in...")
                with console.status("[info]Authenticating...[/info]", spinner="dots"):
                    data = self.client.login(email, new_pass)
                
            else:
                raise e

        # Standard Login Success
        token = data.get("access_token")
        if not token:
            raise CLIError("Login failed: no token returned.")

        # Extract role/clearance tokens from JWT payload to persist for selection/overrides
        role_tokens = []
        clearance_tokens = []
        try:
            payload = jwt.decode(token, options={"verify_signature": False})
            role_tokens = payload.get("role_tokens") or []
            clearance_tokens = payload.get("clearance_tokens") or []
        except Exception:
            role_tokens = []
            clearance_tokens = []

        self.session_store.save(
            token=token,
            email=email,
            user_id=data.get("user_id", 0),
        )
        print_success(f"Logged in as {email}")

    def keygen(self, password: str | None) -> None:
        password = password or getpass("Password (your login password) to encrypt the private key: ")
        if not password:
            raise CLIError("Password is required to encrypt the private key.")

        session = self.session_store.load() or {}
        user_label = session.get("email")
        print_info("Generating RSA keypair...")
        public_path, private_path = self.key_manager.generate(password, user_label)
        print_success(f"Public key: {public_path}")
        print_success(f"Private key (encrypted): {private_path}")

    def upload_vault(self, directory: Path | None, password: str | None) -> None:
        password = password or getpass("Password to decrypt private_key.pem: ")
        if not password:
            raise CLIError("Password is required to use PEM files.")
        
        session = self.session_store.load() or {}
        user_label = session.get("email")
        with console.status("[info]Uploading vault...[/info]", spinner="dots"):
            payload = self.key_manager.build_payload_from_pems(password, directory, username=user_label)
            self.client.upload_vault(payload)
        print_success("Private key vault uploaded successfully.")

    def keys_list(self) -> None:
        with console.status("[info]Fetching public keys...[/info]", spinner="dots"):
            data = self.client.list_keys()
        
        if not data:
            print_info("No public keys found.")
            return
        
        table = create_table("Public Keys")
        table.add_column("User ID", style="cyan", justify="right")
        table.add_column("Username", style="white")
        table.add_column("Public Key", style="dim", max_width=50)
        
        # API returns dict keyed by user_id: {user_id: {username, public_key}}
        for user_id, info in data.items():
            if isinstance(info, dict):
                public_key = info.get("public_key", "")
                key_preview = (public_key[:60] + "...") if public_key else "N/A"
                table.add_row(
                    str(user_id),
                    info.get("username", "N/A"),
                    key_preview,
                )
            else:
                # Fallback if format differs
                table.add_row(str(user_id), "N/A", str(info)[:60] + "...")
        
        console.print(table)

    def key_get(self, user: int | str) -> None:
        user_id = self._resolve_user_identifier(str(user))
        with console.status("[info]Fetching public key...[/info]", spinner="dots"):
            data = self.client.get_key(user_id)
        
        table = create_table(f"Public Key for User {user_id}")
        table.add_column("Field", style="cyan")
        table.add_column("Value", style="white")
        
        for key, value in data.items():
            if key == "public_key" and value:
                value = value[:80] + "..." if len(value) > 80 else value
            table.add_row(key, str(value) if value else "N/A")
        
        console.print(table)

    def users_list(self) -> None:
        with console.status("[info]Fetching users...[/info]", spinner="dots"):
            data = self.client.list_users()
        
        if not data:
            print_info("No users found.")
            return
        
        table = create_table("Users")
        table.add_column("ID", style="cyan", justify="right")
        table.add_column("Username", style="white")
        table.add_column("Email", style="dim")
        table.add_column("Name", style="white")
        table.add_column("Role", justify="center")
        table.add_column("Active", justify="center")
        
        for user in data:
            role_token = user.get("active_role_token") or user.get("role_token")
            role_value = role_token.get("role") if isinstance(role_token, dict) else None
            role_text = format_role(role_value or user.get("current_role") or user.get("role"))
            active = "✓" if user.get("is_active") else "✗"
            active_style = "green" if user.get("is_active") else "red"
            table.add_row(
                str(user.get("id", "N/A")),
                user.get("username", "N/A"),
                user.get("email", "N/A"),
                user.get("name", "N/A"),
                role_text,
                f"[{active_style}]{active}[/{active_style}]",
            )
        console.print(table)

    # --- Departments ---
    def departments_list(self) -> None:
        with console.status("[info]Fetching departments...[/info]", spinner="dots"):
            data = self.client.list_departments()
        
        if not data:
            print_info("No departments found.")
            return
        
        table = create_table("Departments")
        table.add_column("ID", style="cyan", justify="right")
        table.add_column("Name", style="white")
        table.add_column("Description", style="dim")
        
        for dept in data:
            table.add_row(
                str(dept.get("id", "N/A")),
                dept.get("name", "N/A"),
                dept.get("description") or "-",
            )
        console.print(table)

    def department_create(self) -> None:
        name = get_prompt("Department name")
        if not name:
            raise CLIError("Name is required.")
        description = get_prompt("Description (optional)") or None
        
        with console.status("[info]Creating department...[/info]", spinner="dots"):
            result = self.client.create_department(name, description)
        
        print_success(f"Created department: {result.get('name')} (ID: {result.get('id')})")

    def department_delete(self) -> None:
        dept_input = get_prompt("Department ID to delete")
        try:
            dept_id = int(dept_input)
        except ValueError:
            raise CLIError("Invalid department id.")
        
        if not confirm(f"Delete department {dept_id}?"):
            print_info("Cancelled.")
            return
        
        with console.status("[info]Deleting department...[/info]", spinner="dots"):
            self.client.delete_department(dept_id)
        print_success("Department deleted.")

    # --- Users ---
    def users_create(self) -> None:
        username = get_prompt("Username")
        email = get_prompt("Email")
        name = get_prompt("Full name")
        role = get_prompt("Role (ADMINISTRATOR, SECURITY_OFFICER, TRUSTED_OFFICER, USER, AUDITOR)") or "USER"
        if not username or not email or not name:
            raise CLIError("Username, email, and name are required.")
        
        with console.status("[info]Creating user...[/info]", spinner="dots"):
            result = self.client.create_user(username, email, name, role)
        
        created_username = result.get("username") or username
        created_id = result.get("id", "N/A")
        otp = result.get("one_time_password", "N/A")
        role_token = result.get("role_token")
        if role_token:
            print_info("Role token issued:")
            for key in ("id", "role", "expires_at", "token_signature"):
                if key in role_token:
                    print_info(f"  {key}: {role_token[key]}")
        print_success(f"User created: {created_username} (ID: {created_id})")
        print_info(f"One-time password: {otp}")

    def users_delete(self) -> None:
        user_input = get_prompt("User ID or username to delete")
        user_id = self._resolve_user_identifier(user_input)
        
        if not confirm(f"Delete user {user_id}? This cannot be undone"):
            print_info("Cancelled.")
            return
        
        with console.status("[info]Deleting user...[/info]", spinner="dots"):
            self.client.delete_user(user_id)
        print_success("User deleted.")

    def users_update_role(self) -> None:
        user_input = get_prompt("User ID or username to update role")
        user_id = self._resolve_user_identifier(user_input)
        role = get_prompt("New role (SECURITY_OFFICER, TRUSTED_OFFICER, USER, AUDITOR)")
        expires_at = get_prompt("Expires at (ISO 8601, optional)") or None
        justification = get_prompt("Justification (optional)") or None
        
        with console.status("[info]Updating role...[/info]", spinner="dots"):
            result = self.client.update_user_role(user_id, role, expires_at, justification)
        
        print_success(f"Role updated to {role}")

    def status(self) -> None:
        session = self.session_store.load()
        if not session:
            print_info("No stored session.")
            return
        
        token_preview = (session.get("token") or "")[:20] + "..."
        role = None
        clearance = None
        base_role = None
        clearance_tokens = []
        clearance_override_id = session.get("clearance_token_override")
        try:
            payload = jwt.decode(session.get("token", ""), options={"verify_signature": False})
            clearance_tokens = payload.get("clearance_tokens") or []
            clearance_payload = clearance_tokens[0] if clearance_tokens else None
            base_role = payload.get("base_role")
            clearance = None
            if clearance_payload:
                clearance = {
                    "level": clearance_payload.get("clearance_level"),
                    "departments": clearance_payload.get("authorized_departments"),
                }
        except Exception:
            pass
        # Prefer explicit clearance override for display/effective selection
        if clearance_override_id is not None:
            try:
                payload = jwt.decode(session.get("token", ""), options={"verify_signature": False})
                for ct in payload.get("clearance_tokens") or []:
                    if isinstance(ct, dict) and ct.get("id") == clearance_override_id:
                        clearance = {
                            "level": ct.get("clearance_level"),
                            "departments": ct.get("authorized_departments", []),
                        }
                        break
            except Exception:
                pass
        elif not clearance and clearance_tokens:
            first = clearance_tokens[0]
            if isinstance(first, dict):
                clearance = {
                    "level": first.get("clearance_level"),
                    "departments": first.get("authorized_departments", []),
                }
        # Prefer overrides / stored list
        override_id = session.get("role_token_override")
        if override_id is not None:
            try:
                payload = jwt.decode(session.get("token", ""), options={"verify_signature": False})
                role_tokens = payload.get("role_tokens") or []
                for rt in role_tokens:
                    if isinstance(rt, dict) and rt.get("id") == override_id:
                        role = rt.get("role")
                        break
                if not role:
                    role = payload.get("base_role")
            except Exception:
                pass
        elif not role:
            try:
                payload = jwt.decode(session.get("token", ""), options={"verify_signature": False})
                role_tokens = payload.get("role_tokens") or []
                if role_tokens and isinstance(role_tokens[0], dict):
                    role = role_tokens[0].get("role")
                else:
                    role = payload.get("base_role")
            except Exception:
                pass
        
        print_header("Session Status")
        
        table = create_table()
        table.add_column("Field", style="cyan", width=15)
        table.add_column("Value", style="white")
        
        table.add_row("Email", session.get("email", "N/A"))
        table.add_row("User ID", str(session.get("user_id", "N/A")))
        table.add_row("Role", str(role or base_role or "N/A"))
        table.add_row("Saved At", session.get("saved_at", "N/A"))
        table.add_row("Token", token_preview)
        
        if clearance:
            table.add_row("Clearance Level", str(clearance.get("level", "N/A")))
            table.add_row("Departments", self._format_departments(clearance.get("departments", [])))
        
        console.print(table)

    def logout(self) -> None:
        self.session_store.clear()
        print_success("Session cleared.")

    # --- File Transfers ---

    def upload_file(self) -> None:
        file_path = get_prompt("File path to upload")
        path = Path(file_path)
        if not path.exists() or not path.is_file():
            print_error("File not found.")
            return

        classification = get_prompt("Classification (UNCLASSIFIED, CONFIDENTIAL, SECRET, TOP_SECRET) [UNCLASSIFIED]") or "UNCLASSIFIED"
        depts_input = get_prompt("Departments (comma separated IDs, optional)")
        departments = []
        if depts_input:
             try:
                 departments = [int(d.strip()) for d in depts_input.split(",")]
             except ValueError:
                 print_error("Invalid department IDs.")
                 return

        is_public = get_prompt("Is this a public share? (y/n) [n]").strip().lower() == "y"
        
        expiry_days = get_prompt("Expires in (days) [7]") or "7"
        try:
            expires_at = (datetime.utcnow() + timedelta(days=int(expiry_days))).isoformat()
        except ValueError:
            print_error("Invalid days.")
            return

        override_justification = get_prompt("Override justification (optional)") or None

        # Select cipher mode (two ciphers supported as per spec)
        cipher_choice = get_prompt("Cipher mode (1=AES-256-GCM, 2=ChaCha20-HMAC-SHA256) [1]") or "1"
        try:
            cipher_mode = parse_cipher_choice(cipher_choice)
        except ValueError as e:
            print_error(str(e))
            return
        
        print_info(f"Using cipher: {get_cipher_display_name(cipher_mode)}")

        # 1. Generate File Key for selected cipher
        print_info("Generating encryption key...")
        file_key = generate_file_key(cipher_mode)
        
        # 2. Encrypt File Content using selected cipher
        print_info("Encrypting file...")
        file_data = path.read_bytes()
        encrypted_blob = encrypt_file(file_data, file_key, cipher_mode)

        encrypted_file_keys = {}
        share_fragment = ""

        if is_public:
            # Public share: key goes in URL fragment
            share_fragment = base64.urlsafe_b64encode(file_key).decode("utf-8")
        else:
            # Private share: encrypt file key for recipients
            recipients_input = get_prompt("Recipient usernames/IDs (comma separated)")
            recipient_ids = set()
            if recipients_input:
                try:
                    identifiers = [uid.strip() for uid in recipients_input.split(",") if uid.strip()]
                    recipient_ids = {self._resolve_user_identifier(uid) for uid in identifiers}
                except CLIError as exc:
                    print_error(str(exc))
                    return
            
            # Always add self to recipients to ensure uploader can download/manage
            session = self.session_store.load()
            if session and session.get("user_id"):
                recipient_ids.add(session["user_id"])

            if not recipient_ids:
                print_error("No recipients specified.")
                return

            with console.status("[info]Encrypting key for recipients...[/info]", spinner="dots"):
                for uid in recipient_ids:
                    try:
                        key_data = self.client.get_key(uid)
                        pem_str = key_data.get("public_key")
                        if not pem_str:
                            print_warning(f"No public key found for user {uid}, skipping.")
                            continue
                        
                        public_key = serialization.load_pem_public_key(pem_str.encode("utf-8"))
                        
                        encrypted_key = public_key.encrypt(
                            file_key,
                            padding.OAEP(
                                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                                algorithm=hashes.SHA256(),
                                label=None
                            )
                        )
                        encrypted_file_keys[str(uid)] = base64.b64encode(encrypted_key).decode("utf-8")
                    except Exception as e:
                        print_error(f"Error encrypting for user {uid}: {e}")
            
            if not encrypted_file_keys:
                print_error("Failed to encrypt key for any recipients. Aborting.")
                return
            # override_justification already captured above

        # 3. Upload
        try:
            files = {"file": (path.name, encrypted_blob, "application/octet-stream")}
            data = {
                "classification_level": classification,
                "departments": json.dumps(departments),
                "is_public": str(is_public).lower(), # FastAPI Form boolean handling
                "expires_at": expires_at,
                "encrypted_file_keys": json.dumps(encrypted_file_keys) if encrypted_file_keys else None,
                "override_justification": override_justification,
            }

            clearance_token_payload = None
            clearance_input = get_prompt("Clearance token ID to use (optional)")
            if clearance_input:
                try:
                    token_id = int(clearance_input)
                    session = self.session_store.load() or {}
                    if not session.get("user_id"):
                        raise CLIError("No stored session; cannot resolve clearance token.")
                    try:
                        token = self.client.get_clearance(session["user_id"], token_id)
                        clearance_token_payload = json.dumps(token)
                    except CLIError as exc:
                        # If the requested token is missing, fall back to the active one and hint the id
                        if "404" in str(exc):
                            active = self.client.get_clearance(session["user_id"])
                            active_id = active.get("id", "unknown")
                            print_warning(f"No clearance token {token_id} found for this account. Using active token {active_id} instead.")
                            clearance_token_payload = json.dumps(active)
                        else:
                            raise
                except ValueError:
                    print_error("Invalid clearance token id.")
                    return
                except CLIError as exc:
                    print_error(str(exc))
                    return
            
            with console.status("[info]Uploading encrypted file...[/info]", spinner="dots"):
                resp = self.client.upload_transfer(files, data, clearance_token=clearance_token_payload)
            
            print_success("Transfer created successfully!")
            
            # Display result as table
            table = create_table("Transfer Details")
            table.add_column("Field", style="cyan")
            table.add_column("Value", style="white")
            table.add_row("Transfer ID", str(resp.get("id", "N/A")))
            table.add_row("Filename", resp.get("filename", "N/A"))
            table.add_row("Classification", str(resp.get("classification_level", "N/A")))
            table.add_row("Public", "Yes" if is_public else "No")
            table.add_row("Expires At", resp.get("expires_at", "N/A"))
            console.print(table)
            
            if is_public:
                console.print()
                link = f"{self.client.base_url}/download/{resp['id']}?share_token={resp.get('share_token')}#{share_fragment}"
                panel = create_panel(
                    f"[bold]{link}[/bold]\n\n[dim]Share this FULL link. The server does NOT know the key.[/dim]",
                    title="[success]Public Link[/success]",
                )
                console.print(panel)
            else:
                console.print()
                link = f"{self.client.base_url}/download/{resp['id']}?share_token={resp.get('share_token')}"
                panel = create_panel(
                    f"[bold]{link}[/bold]\n\n[dim]Recipients must be logged in and have the encrypted key entry.[/dim]",
                    title="[info]Private Link[/info]",
                )
                console.print(panel)
            
        except Exception as e:
            print_error(f"Upload failed: {e}")


    def list_transfers(self, clearance_token: str | None = None) -> None:
        token_payload = clearance_token
        if token_payload is None:
            clearance_input = get_prompt("Clearance token ID to use (optional)")
            if clearance_input:
                try:
                    token_id = int(clearance_input)
                    session = self.session_store.load() or {}
                    if not session.get("user_id"):
                        raise CLIError("No stored session; cannot resolve clearance token.")
                    try:
                        token = self.client.get_clearance(session["user_id"], token_id)
                        token_payload = json.dumps(token)
                    except CLIError as exc:
                        if "404" in str(exc):
                            active = self.client.get_clearance(session["user_id"])
                            active_id = active.get("id", "unknown")
                            print_warning(f"No clearance token {token_id} found. Using active token {active_id} instead.")
                            token_payload = json.dumps(active)
                        else:
                            raise
                except ValueError:
                    print_error("Invalid clearance token id.")
                    return
                except CLIError as exc:
                    print_error(str(exc))
                    return
        with console.status("[info]Fetching transfers...[/info]", spinner="dots"):
            data = self.client.list_transfers(clearance_token=token_payload)
        
        if not data:
            print_info("No transfers found.")
            return
        
        table = create_table("My Transfers")
        table.add_column("ID", style="cyan", justify="right")
        table.add_column("Filename", style="white")
        table.add_column("Classification", justify="center")
        table.add_column("Public", justify="center")
        table.add_column("Expires At", style="dim")
        
        for transfer in data:
            classification_text = format_classification(transfer.get("classification_level"))
            is_public = "✓" if transfer.get("is_public") else "✗"
            table.add_row(
                str(transfer.get("id", "N/A")),
                transfer.get("filename", "N/A"),
                classification_text,
                is_public,
                transfer.get("expires_at", "N/A")[:10] if transfer.get("expires_at") else "N/A",
            )
        console.print(table)

    def _parse_transfer_link(self, link: str) -> tuple[int, str | None, str | None]:
        """Extract transfer id, share token (raw query), and key fragment from a share link."""
        from urllib.parse import urlparse, parse_qs

        parsed = urlparse(link)
        parts = [p for p in parsed.path.split("/") if p]
        if not parts:
            raise CLIError("Invalid link: missing transfer id.")
        try:
            transfer_id = int(parts[-1])
        except ValueError:
            raise CLIError("Invalid link: transfer id must be an integer.")
        fragment = parsed.fragment or None
        share_token = None
        if parsed.query:
            qs = parse_qs(parsed.query)
            share_token = qs.get("share_token", [None])[0] or parsed.query
        return transfer_id, share_token, fragment

    def download_file(self, link: str, clearance_token: str | None = None) -> None:
        try:
            transfer_id, share_token, link_fragment = self._parse_transfer_link(link)
        except CLIError as exc:
            print_error(str(exc))
            return
        token_payload = clearance_token

        # Optional override justification (Trusted Officer MLS bypass)
        override = get_prompt("Override justification (optional)") or None

        # 1. Get Metadata
        with console.status("[info]Fetching transfer metadata...[/info]", spinner="dots"):
            meta = self.client.get_transfer(
                transfer_id,
                clearance_token=token_payload,
                share_token=share_token,
                override_justification=override,
            )

        print_header(f"Transfer {transfer_id}")
        
        table = create_table()
        table.add_column("Field", style="cyan", width=20)
        table.add_column("Value", style="white")
        table.add_row("Filename", meta.get("filename", "N/A"))
        table.add_row("Classification", str(meta.get("classification_level", "N/A")))
        table.add_row("Public", "Yes" if meta.get("is_public") else "No")
        table.add_row("Expires At", meta.get("expires_at", "N/A"))
        console.print(table)

        # 2. Get File Key
        file_key = None
        
        if meta.get("is_public"):
            fragment = link_fragment
            if not fragment:
                print_error("Key fragment is required for public downloads.")
                return
            try:
                file_key = base64.urlsafe_b64decode(fragment)
            except Exception:
                print_error("Invalid key fragment format.")
                return
        else:
            # Private transfer: decrypt user's specific key
            encrypted_keys = meta.get("encrypted_file_keys")
            session = self.session_store.load()
            my_uid = str(session["user_id"])
            
            # NOTE: Server will 403 before this if MLS fails, but if we get here and key is missing:
            if not encrypted_keys or my_uid not in encrypted_keys:
                print_error("You do not have access to decrypt this file (no key found for your user ID).")
                return
            
            enc_key_b64 = encrypted_keys[my_uid]
            
            # Load private key
            password = getpass("Password to decrypt your private key: ")
            try:
                key_dir = KEYS_DIR
                if session and session.get("email"):
                    safe = "".join(c if c.isalnum() or c in ("-", "_", ".") else "_" for c in session["email"].strip())
                    key_dir = KEYS_DIR / safe
                private_path = key_dir / "private_key.pem"
                if not private_path.exists():
                    print_error(f"Private key not found at {private_path}")
                    return
                
                private_key = serialization.load_pem_private_key(
                    private_path.read_bytes(),
                    password.encode("utf-8")
                )
                
                file_key = private_key.decrypt(
                    base64.b64decode(enc_key_b64),
                    padding.OAEP(
                        mgf=padding.MGF1(algorithm=hashes.SHA256()),
                        algorithm=hashes.SHA256(),
                        label=None
                    )
                )
            except ValueError:
                print_error("Incorrect password or corrupted key.")
                return
            except Exception as e:
                print_error(f"Decryption failed: {e}")
                return

        # 3. Download Encrypted Blob
        print_info("Downloading encrypted blob...")
        try:
            with console.status("[info]Downloading...[/info]", spinner="dots"):
                encrypted_blob = self.client.download_transfer_blob(
                    transfer_id,
                    clearance_token=token_payload,
                    share_token=share_token,
                    override_justification=override,
                )
        except CLIError:
            print_error("Download denied by server (likely MLS violation).")
            return
        
        # 4. Decrypt Content (auto-detects cipher mode from header)
        try:
            print_info("Decrypting file...")
            plaintext, cipher_used = decrypt_file(encrypted_blob, file_key)
            print_info(f"Cipher used: {get_cipher_display_name(cipher_used)}")
            
            out_name = f"downloaded_{meta.get('filename')}"
            with open(out_name, "wb") as f:
                f.write(plaintext)
            
            print_success(f"File decrypted and saved to: {out_name}")
            
        except ValueError as e:
            print_error(f"Decryption of file content failed: {e}")
            print_warning("The file key might be incorrect or the file corrupted.")

    def audit_log(self) -> None:
        with console.status("[info]Fetching audit log...[/info]", spinner="dots"):
            data = self.client.get_audit_log()
        
        if not data:
            print_info("Audit log is empty.")
            return
        
        table = create_table("Audit Log")
        table.add_column("ID", style="cyan", justify="right")
        table.add_column("Timestamp", style="dim")
        table.add_column("Action", style="white")
        table.add_column("User ID", justify="right")
        table.add_column("Details", style="dim", max_width=30)
        table.add_column("Hash", style="dim", max_width=20)
        
        for entry in data:
            details = entry.get("details", "")
            if isinstance(details, dict):
                details = json.dumps(details)
            details_preview = (details[:27] + "...") if len(str(details)) > 30 else str(details)
            
            hash_val = entry.get("hash", "")
            hash_preview = hash_val[:17] + "..." if len(hash_val) > 20 else hash_val
            
            table.add_row(
                str(entry.get("id", "N/A")),
                entry.get("timestamp", "N/A")[:19] if entry.get("timestamp") else "N/A",
                entry.get("action", "N/A"),
                str(entry.get("user_id", "N/A")),
                details_preview,
                hash_preview,
            )
        console.print(table)

    def audit_validate(self) -> None:
        entry_id_input = get_prompt("Log Entry ID to validate")
        try:
            entry_id = int(entry_id_input)
        except ValueError:
            print_error("Invalid Entry ID.")
            return

        # 1. Fetch log to get prev_hash
        with console.status("[info]Fetching log entry...[/info]", spinner="dots"):
            log_entries = self.client.get_audit_log()
        target_entry = next((e for e in log_entries if e["id"] == entry_id), None)
        
        if not target_entry:
            print_error(f"Log entry {entry_id} not found.")
            return

        prev_hash = target_entry.get("prev_hash") or ""
        print_info(f"Signing validation for entry {entry_id}")
        print_info(f"Previous hash: {prev_hash[:40]}...")

        # 2. Load private key to sign
        password = getpass("Password to decrypt your private key: ")
        try:
            session = self.session_store.load() or {}
            key_dir = KEYS_DIR
            if session and session.get("email"):
                safe = "".join(c if c.isalnum() or c in ("-", "_", ".") else "_" for c in session["email"].strip())
                key_dir = KEYS_DIR / safe
            private_path = key_dir / "private_key.pem"
            if not private_path.exists():
                print_error(f"Private key not found at {private_path}")
                return
            
            private_key = serialization.load_pem_private_key(
                private_path.read_bytes(),
                password.encode("utf-8")
            )
            
            # 3. Sign the prev_hash
            print_info("Signing hash chain entry...")
            signature = private_key.sign(
                prev_hash.encode("utf-8"),
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            signature_b64 = base64.b64encode(signature).decode("utf-8")
            
        except ValueError:
            print_error("Incorrect password or corrupted key.")
            return
        except Exception as e:
            print_error(f"Signing failed: {e}")
            return

        # 4. Submit validation
        document = get_prompt("Validation Document/Note (optional)") or None
        
        with console.status("[info]Submitting validation...[/info]", spinner="dots"):
            res = self.client.validate_audit_log(entry_id, signature_b64, document)
        
        print_success("Validation submitted successfully!")

    def issue_clearance(self) -> None:
        user_input = get_prompt("User ID or username")
        try:
            user_id = self._resolve_user_identifier(user_input)
        except CLIError as exc:
            print_error(str(exc))
            return
        
        level = get_prompt("Clearance Level (UNCLASSIFIED, CONFIDENTIAL, SECRET, TOP_SECRET)")
        depts_input = get_prompt("Authorized Departments (comma separated IDs)")
        departments = []
        if depts_input:
             try:
                 departments = [int(d.strip()) for d in depts_input.split(",")]
             except ValueError:
                 print_error("Invalid department IDs.")
                 return
        
        expires_at = None
        expiry_days = get_prompt("Expires in (days) [30]") or "30"
        try:
            expires_at = (datetime.utcnow() + timedelta(days=int(expiry_days))).isoformat()
        except ValueError:
            print_error("Invalid days.")
            return
            
        justification = get_prompt("Justification (optional)") or None

        with console.status("[info]Issuing clearance...[/info]", spinner="dots"):
            res = self.client.issue_clearance(user_id, level, departments, expires_at, justification)
        
        print_success(f"Clearance issued: {level}")
        print_info(f"Departments: {self._format_departments(departments)}")
        print_info(f"Expires: {expires_at}")

    def revoke_clearance(self) -> None:
        user_input = get_prompt("User ID or username")
        try:
            user_id = self._resolve_user_identifier(user_input)
        except CLIError as exc:
            print_error(str(exc))
            return

        token_input = get_prompt("Clearance Token ID to revoke")
        try:
            token_id = int(token_input)
        except ValueError:
            print_error("Invalid token ID.")
            return
        
        if not confirm(f"Revoke clearance token {token_id} for user {user_id}?"):
            print_info("Cancelled.")
            return
        
        with console.status("[info]Revoking clearance...[/info]", spinner="dots"):
            res = self.client.revoke_clearance(user_id, token_id)
        
        print_success("Clearance revoked successfully.")

    def user_clearance(self) -> None:
        user_input = get_prompt("User ID or username")
        try:
            user_id = self._resolve_user_identifier(user_input)
        except CLIError as exc:
            print_error(str(exc))
            return

        # Allow Security Officer to fetch a specific token
        token_id = None
        role = self._current_role()
        if role == "SECURITY_OFFICER":
            token_input = get_prompt("Specific clearance token ID (optional)")
            if token_input:
                try:
                    token_id = int(token_input)
                except ValueError:
                    print_error("Invalid token id.")
                    return

        with console.status("[info]Fetching clearance...[/info]", spinner="dots"):
            data = self.client.get_clearance(user_id, token_id)

        tokens = data if isinstance(data, list) else [data]
        table = create_table(f"Clearance for user {user_id}")
        table.add_column("ID", style="cyan")
        table.add_column("Level", style="white")
        table.add_column("Departments", style="white")
        table.add_column("Issued By", style="white")
        table.add_column("Expires At", style="white")
        table.add_column("Signature", style="dim")
        for token in tokens:
            sig = token.get("token_signature") or ""
            sig_preview = sig[:20] + "..." if len(sig) > 23 else sig
            table.add_row(
                str(token.get("id", "N/A")),
                str(token.get("clearance_level", "N/A")),
                str(token.get("authorized_departments", [])),
                str(token.get("issued_by", "N/A")),
                str(token.get("expires_at", "N/A")),
                sig_preview,
            )
        console.print(table)
