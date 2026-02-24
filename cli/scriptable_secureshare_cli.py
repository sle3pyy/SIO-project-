"""
Non-interactive SecureShare CLI.

Provides argparse-driven subcommands for all major operations so they can be
scripted without the interactive menu. Reuses the same client, key, and crypto
logic as the interactive CommandHandler.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
from datetime import datetime, timedelta
from getpass import getpass
from pathlib import Path
from typing import List, Optional

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import jwt

from api_client import ApiClient
from commands import CommandHandler
from config import DEFAULT_BASE_URL, KEYS_DIR
from exceptions import CLIError
from key_manager import KeyManager
from session_store import SessionStore
from theme import (
    console,
    print_error,
    print_header,
    print_info,
    print_success,
    print_warning,
    create_panel,
    create_table,
)


def _user_key_dir(base: Path, session: Optional[dict]) -> Path:
    if session and session.get("email"):
        safe = "".join(c if c.isalnum() or c in ("-", "_", ".") else "_" for c in session["email"].strip())
        return base / safe
    return base


def _parse_departments(raw: Optional[str]) -> List[int]:
    if not raw:
        return []
    try:
        return [int(d.strip()) for d in raw.split(",") if d.strip()]
    except ValueError:
        raise CLIError("Invalid departments list (expected comma-separated integers).")


def _parse_recipients(raw: Optional[str]) -> List[str]:
    if not raw:
        return []
    return [uid.strip() for uid in raw.split(",") if uid.strip()]


def _resolve_clearance_token(session_store: SessionStore, client: ApiClient, token_id: Optional[int]) -> Optional[str]:
    if token_id is None:
        return None
    session = session_store.load() or {}
    user_id = session.get("user_id")
    if not user_id:
        raise CLIError("No stored session; cannot resolve clearance token.")
    try:
        payload = client.get_clearance(user_id, token_id)
        return json.dumps(payload)
    except CLIError as exc:
        if "404" in str(exc):
            active = client.get_clearance(user_id)
            active_id = active.get("id", "unknown")
            print_warning(f"No clearance token {token_id} for this account. Using active token {active_id} instead.")
            return json.dumps(active)
        raise


def _apply_role_token_override(session_store: SessionStore, role_token_id: Optional[int]) -> None:
    """Persist a selected role token id (validated against JWT role_tokens) for subsequent requests."""
    if role_token_id is None:
        return
    session = session_store.load() or {}
    tokens = []
    token = session.get("token")
    if token:
        try:
            payload = jwt.decode(token, options={"verify_signature": False})
            tokens = payload.get("role_tokens") or []
        except Exception:
            tokens = []
    if not any(isinstance(t, dict) and t.get("id") == role_token_id for t in tokens):
        raise CLIError(f"Role token id {role_token_id} not found in token payload.")
    session_store.update_role_token_override(role_token_id)


def _apply_clearance_token_override(session_store: SessionStore, client: ApiClient, clearance_token_id: Optional[int]) -> None:
    """Persist a selected clearance token id (validated via API) for subsequent requests."""
    if clearance_token_id is None:
        return
    session = session_store.load() or {}
    user_id = session.get("user_id")
    if not user_id:
        raise CLIError("No stored session; cannot set clearance token override.")
    try:
        client.get_clearance(user_id, clearance_token_id)
        session_store.update_clearance_token_override(clearance_token_id)
    except CLIError as exc:
        raise CLIError(f"Failed to set clearance token override: {exc}")

def upload_file_cmd(args, client: ApiClient, session_store: SessionStore, resolver) -> None:
    path = Path(args.file)
    if not path.exists() or not path.is_file():
        raise CLIError(f"File not found: {path}")

    classification = args.classification.upper()
    departments = _parse_departments(args.departments)
    is_public = args.public

    # Compute expiry
    if args.expires_at:
        try:
            expires_at = datetime.fromisoformat(args.expires_at)
        except ValueError:
            raise CLIError("Invalid --expires-at (must be ISO 8601).")
    else:
        expires_at = datetime.utcnow() + timedelta(days=int(args.expires_in_days))

    # Generate file key and encrypt file
    print_info("Generating encryption key...")
    file_key = AESGCM.generate_key(bit_length=256)

    print_info("Encrypting file...")
    aesgcm = AESGCM(file_key)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, path.read_bytes(), None)
    encrypted_blob = nonce + ciphertext

    encrypted_file_keys: dict[str, str] = {}
    share_fragment = ""

    if is_public:
        share_fragment = base64.urlsafe_b64encode(file_key).decode("utf-8")
    else:
        recipients_raw = _parse_recipients(args.recipients)
        recipients: set[int] = set()
        for ident in recipients_raw:
            try:
                recipients.add(resolver(ident))
            except CLIError as exc:
                raise CLIError(str(exc))
        session = session_store.load() or {}
        if session.get("user_id"):
            recipients.add(session["user_id"])
        if not recipients:
            raise CLIError("Private share requires at least one recipient (--recipients).")

        for uid in recipients:
            key_data = client.get_key(uid)
            pem_str = key_data.get("public_key")
            if not pem_str:
                print_warning(f"No public key for user {uid}, skipping.")
                continue
            public_key = serialization.load_pem_public_key(pem_str.encode("utf-8"))
            encrypted_key = public_key.encrypt(
                file_key,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None,
                ),
            )
            encrypted_file_keys[str(uid)] = base64.b64encode(encrypted_key).decode("utf-8")

        if not encrypted_file_keys:
            raise CLIError("Failed to encrypt key for any recipients.")

    files = {"file": (path.name, encrypted_blob, "application/octet-stream")}
    data = {
        "classification_level": classification,
        "departments": json.dumps(departments),
        "is_public": str(is_public).lower(),
        "expires_at": expires_at.isoformat(),
        "encrypted_file_keys": json.dumps(encrypted_file_keys) if encrypted_file_keys else None,
        "integrity_hash": args.integrity_hash,
        "override_justification": args.override_justification,
    }

    clearance_token = _resolve_clearance_token(session_store, client, args.clearance_token_id)

    print_info("Uploading encrypted file...")
    resp = client.upload_transfer(files, data, clearance_token=clearance_token)
    print_success(f"Transfer created (id={resp.get('id')})")
    print_info(f"Filename: {resp.get('filename')}, Classification: {resp.get('classification_level')}, Expires: {resp.get('expires_at')}")

    # Build unguessable link using share_token from backend
    share_token = resp.get("share_token")
    link = f"{client.base_url}/download/{resp['id']}?share_token={share_token}"
    if is_public:
        # Surface share fragment for automated tests or tooling that inspects the client
        try:
            setattr(client, "last_share_fragment", share_fragment)
        except Exception:
            pass
        public_link = f"{link}#{share_fragment}"
        panel = create_panel(
            f"[bold]{public_link}[/bold]\n\n[dim]Share this FULL link. The server does NOT know the key.[/dim]",
            title="[success]Public Link[/success]",
        )
        console.print(panel)
    else:
        # Private share: provide a pointer-only link (access still requires auth and encrypted key)
        panel = create_panel(
            f"[bold]{link}[/bold]\n\n[dim]Recipients must be logged in and have the encrypted key entry.[/dim]",
            title="[info]Private Link[/info]",
        )
        console.print(panel)


def _parse_transfer_link(link: str) -> tuple[int, str | None, str | None]:
    """Extract transfer id, share token (raw query), and key fragment from a share link."""
    from urllib.parse import urlparse, parse_qs

    parsed = urlparse(link)
    # Expect the transfer id as the last path segment
    path_parts = [p for p in parsed.path.split("/") if p]
    if not path_parts:
        raise CLIError("Invalid link: missing transfer id in path.")
    try:
        transfer_id = int(path_parts[-1])
    except ValueError:
        raise CLIError("Invalid link: transfer id must be an integer.")
    fragment = parsed.fragment or None
    if parsed.query:
        qs = parse_qs(parsed.query)
        share_token = qs.get("share_token", [None])[0] or parsed.query
    else:
        share_token = None
    return transfer_id, share_token, fragment


def download_file_cmd(args, client: ApiClient, keys_dir: Path, session_store: SessionStore) -> None:
    if not args.link:
        raise CLIError("Download requires a link.")

    transfer_id, share_token, key_fragment = _parse_transfer_link(args.link)
    # Fragment comes from the link for public shares; no override needed

    print_info("Fetching transfer metadata...")
    clearance_token = _resolve_clearance_token(session_store, client, args.clearance_token_id)
    meta = client.get_transfer(
        transfer_id,
        clearance_token=clearance_token,
        override_justification=args.override_justification,
        share_token=share_token,
    )

    file_key = None
    if meta.get("is_public"):
        fragment = key_fragment
        if not fragment:
            raise CLIError("Public download requires --key-fragment (value after # in the link).")
        try:
            file_key = base64.urlsafe_b64decode(fragment)
        except Exception as exc:
            raise CLIError(f"Invalid key fragment: {exc}")
    else:
        enc_keys = meta.get("encrypted_file_keys") or {}
        session = SessionStore().load() or {}
        my_uid = str(session.get("user_id"))
        if not my_uid or my_uid not in enc_keys:
            raise CLIError("No encrypted key for this user; access denied.")
        password = args.password or getpass("Password to decrypt your private key: ")
        private_path = _user_key_dir(keys_dir, session) / "private_key.pem"
        if not private_path.exists():
            raise CLIError(f"Private key not found at {private_path}")
        private_key = serialization.load_pem_private_key(
            private_path.read_bytes(),
            password.encode("utf-8"),
        )
        file_key = private_key.decrypt(
            base64.b64decode(enc_keys[my_uid]),
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

    print_info("Downloading encrypted blob...")
    encrypted_blob = client.download_transfer_blob(
        transfer_id,
        clearance_token=clearance_token,
        override_justification=args.override_justification,
        share_token=share_token,
    )

    nonce = encrypted_blob[:12]
    ciphertext = encrypted_blob[12:]
    aesgcm = AESGCM(file_key)
    plaintext = aesgcm.decrypt(nonce, ciphertext, None)

    out_path = Path(args.output or f"downloaded_{meta.get('filename')}")
    out_path.write_bytes(plaintext)
    print_success(f"File decrypted to {out_path}")


def audit_validate_cmd(args, client: ApiClient, keys_dir: Path) -> None:
    log = client.get_audit_log()
    target = next((e for e in log if e.get("id") == args.entry_id), None)
    if not target:
        raise CLIError(f"Log entry {args.entry_id} not found.")
    prev_hash = target.get("prev_hash") or ""

    password = args.password or getpass("Password to decrypt your private key: ")
    session = SessionStore().load() or {}
    private_path = _user_key_dir(keys_dir, session) / "private_key.pem"
    if not private_path.exists():
        raise CLIError(f"Private key not found at {private_path}")
    private_key = serialization.load_pem_private_key(
        private_path.read_bytes(),
        password.encode("utf-8"),
    )
    signature = private_key.sign(
        prev_hash.encode("utf-8"),
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )
    signature_b64 = base64.b64encode(signature).decode("utf-8")

    res = client.validate_audit_log(args.entry_id, signature_b64, args.document)
    print_success(f"Validation submitted (id={res.get('validation_id')})")


def issue_clearance_cmd(args, client: ApiClient) -> None:
    departments = _parse_departments(args.departments)
    expires_at = datetime.utcnow() + timedelta(days=int(args.expires_in_days))
    res = client.issue_clearance(
        args.user_id,
        args.level.upper(),
        departments,
        expires_at.isoformat(),
        args.justification,
    )
    print_success(f"Clearance issued (id={res.get('clearance_id', 'n/a')})")


def revoke_clearance_cmd(args, client: ApiClient) -> None:
    client.revoke_clearance(args.user_id, args.token_id)
    print_success("Clearance revoked.")


def get_clearance_cmd(args, client: ApiClient, resolver) -> None:
    user_id = resolver(args.user)
    res = client.get_clearance(user_id, args.token_id)
    tokens = res if isinstance(res, list) else [res]
    table = create_table(f"Clearance tokens for user {user_id}")
    table.add_column("ID", style="cyan")
    table.add_column("Level", style="white")
    table.add_column("Departments", style="white")
    table.add_column("Issued By", style="white")
    table.add_column("Expires", style="white")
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


def vault_get_cmd(args, client: ApiClient) -> None:
    res = client.get_vault()
    table = create_table("My Vault")
    table.add_column("Field", style="cyan")
    table.add_column("Value", style="white")
    for key, val in res.items():
        display_val = val[:80] + "..." if isinstance(val, str) and len(val) > 80 else val
        table.add_row(key, str(display_val))
    console.print(table)


def user_info_cmd(args, client: ApiClient) -> None:
    res = client.get_user_info()
    table = create_table("My Info")
    table.add_column("Field", style="cyan")
    table.add_column("Value", style="white")
    for key, val in res.items():
        table.add_row(key, str(val))
    console.print(table)

def user_update_info_cmd(args, client: ApiClient) -> None:
    payload = {}
    if args.password:
        payload["password"] = args.password
    if args.name:
        payload["name"] = args.name
    if args.email:
        payload["email"] = args.email
    if not payload:
        raise CLIError("Provide at least one field to update (--password/--name/--email).")
    res = client.update_user_info(**{k: v for k, v in payload.items()})
    print_success("User info updated.")
    for key, val in res.items():
        print_info(f"{key}: {val}")

def create_user_cmd(args, client: ApiClient) -> None:
    res = client.create_user(args.username, args.email, args.name, args.role)
    username = res.get("username") or args.username
    print_success(f"User created: {username} (id={res.get('id')})")
    otp = res.get("one_time_password")
    if otp:
        print_info(f"One-time password: {otp}")
    role_token = res.get("role_token")
    if role_token:
        print_info("Role token issued:")
        for key in ("id", "role", "expires_at", "token_signature"):
            if key in role_token:
                print_info(f"  {key}: {role_token[key]}")


def update_role_cmd(args, client: ApiClient) -> None:
    res = client.update_user_role(
        args.user_id,
        args.role,
        args.expires_at,
        args.justification,
    )
    new_role = res.get("role") or args.role
    print_success(f"Role updated to {new_role} for user {args.user}")


def create_department_cmd(args, client: ApiClient) -> None:
    res = client.create_department(args.name, args.description)
    dept_name = res.get("name") or args.name
    print_success(f"Department created: {dept_name} (id={res.get('id')})")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Scriptable SecureShare CLI")
    parser.add_argument(
        "--base-url",
        default=DEFAULT_BASE_URL,
        help=f"API base URL (default: {DEFAULT_BASE_URL})",
    )
    parser.add_argument(
        "--keys-dir",
        type=Path,
        default=KEYS_DIR,
        help=f"Directory for PEM files (default: {KEYS_DIR})",
    )
    parser.add_argument(
        "--role-token-id",
        type=int,
        help="Use a specific role token id from your stored role tokens for this invocation",
    )
    parser.add_argument(
        "--clearance-token-id",
        type=int,
        help="Use a specific clearance token id for this invocation (persisted as override)",
    )

    sub = parser.add_subparsers(dest="command", required=True)

    # Auth
    login = sub.add_parser("login", help="Authenticate and store token")
    login.add_argument("--email", required=True)
    login.add_argument("--password", required=True)
    sub.add_parser("logout", help="Call API logout and clear session")
    sub.add_parser("help", help="Show command summary with required flags")

    activate = sub.add_parser("activate", help="Activate account and upload vault")
    activate.add_argument("username")
    activate.add_argument("--otp", required=True, help="One-time password provided by admin")
    activate.add_argument("--password", required=True, help="New login password to set")

    keygen = sub.add_parser("keygen", help="Generate RSA keypair locally")
    keygen.add_argument("--password", required=True, help="Password to encrypt the private key")

    vault = sub.add_parser("upload-vault", help="Upload encrypted key vault")
    vault.add_argument("--password", required=True, help="Password to decrypt private_key.pem")
    vault.add_argument("--dir", type=Path, help="Directory containing PEMs (default: keys-dir)")
    sub.add_parser("vault-get", help="Download encrypted key vault")

    sub.add_parser("keys-list", help="List all users' public keys")
    key_get = sub.add_parser("key-get", help="Fetch a single user's public key")
    key_get.add_argument("user", help="User id or username")

    # Users/roles
    sub.add_parser("users-list", help="List users")
    users_create = sub.add_parser("users-create", help="Create user")
    users_create.add_argument("--username", required=True)
    users_create.add_argument("--email", required=True)
    users_create.add_argument("--name", required=True)
    users_create.add_argument("--role", default="USER")

    users_delete = sub.add_parser("users-delete", help="Delete user")
    users_delete.add_argument("user", help="User id or username")

    users_role = sub.add_parser("users-update-role", help="Update user role")
    users_role.add_argument("user", help="User id or username")
    users_role.add_argument("--role", required=True)
    users_role.add_argument("--expires-at", help="ISO 8601 expiration")
    users_role.add_argument("--justification")

    sub.add_parser("user-info", help="Get current user info")
    user_update_info = sub.add_parser("user-update-info", help="Update current user info")
    user_update_info.add_argument("--password", help="New password")
    user_update_info.add_argument("--name", help="New display name")
    user_update_info.add_argument("--email", help="New email")

    # Departments
    sub.add_parser("departments-list", help="List departments")
    dept_create = sub.add_parser("departments-create", help="Create department")
    dept_create.add_argument("--name", required=True)
    dept_create.add_argument("--description")
    dept_delete = sub.add_parser("departments-delete", help="Delete department")
    dept_delete.add_argument("dept_id", type=int)

    # Files
    transfers = sub.add_parser("transfers-list", help="List my transfers")

    upload = sub.add_parser("upload-file", help="Encrypt and upload a file")
    upload.add_argument("--file", required=True, help="Path to file to upload")
    upload.add_argument("--classification", default="UNCLASSIFIED")
    upload.add_argument("--departments", help="Comma-separated department IDs")
    upload.add_argument("--public", action="store_true", help="Create public share")
    upload.add_argument("--recipients", help="Comma-separated user IDs/usernames for private share")
    upload.add_argument("--expires-in-days", default="7")
    upload.add_argument("--expires-at", help="Explicit ISO 8601 expiry (overrides expires-in-days)")
    upload.add_argument("--integrity-hash", help="Optional integrity hash (client-provided)")
    upload.add_argument("--override-justification", help="Justification for trusted officer MLS bypass")

    download = sub.add_parser("download-file", help="Download and decrypt a transfer")
    download.add_argument("link", help="Full download link (e.g., https://.../download/<id>?<share_token>#<fragment>)")
    download.add_argument("--password", help="Password to decrypt private key (private shares)")
    download.add_argument("--output", help="Output path")
    download.add_argument("--override-justification", help="Justification for trusted officer MLS bypass (when required)")

    # Audit
    sub.add_parser("audit-log", help="View audit log")
    audit_val = sub.add_parser("audit-validate", help="Validate a log entry")
    audit_val.add_argument("entry_id", type=int)
    audit_val.add_argument("--password", help="Password to decrypt private key")
    audit_val.add_argument("--document", help="Optional validation note")

    # Clearance
    issue = sub.add_parser("issue-clearance", help="Issue clearance")
    issue.add_argument("user", help="User id or username")
    issue.add_argument("--level", required=True)
    issue.add_argument("--departments", help="Comma-separated department IDs")
    issue.add_argument("--expires-in-days", default="30")
    issue.add_argument("--justification")

    revoke = sub.add_parser("revoke-clearance", help="Revoke clearance token")
    revoke.add_argument("user", help="User id or username")
    revoke.add_argument("token_id", type=int)

    clearance_get = sub.add_parser("get-clearance", help="Get a user's clearance")
    clearance_get.add_argument("user", help="User id or username")
    clearance_get.add_argument("--token-id", type=int, help="Specific clearance token id (Security Officer can fetch others)")

    # Session helpers
    sub.add_parser("status", help="Show stored session details")

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    # Initialize core components
    session_store = SessionStore()
    key_manager = KeyManager(args.keys_dir)
    client = ApiClient(args.base_url, session_store)
    handler = CommandHandler(session_store, key_manager, client)
    resolver = handler._resolve_user_identifier  # reuse CommandHandler logic

    try:
        cmd = args.command
        if cmd != "login" and args.role_token_id is not None:
            _apply_role_token_override(session_store, args.role_token_id)
        if cmd != "login" and args.clearance_token_id is not None:
            _apply_clearance_token_override(session_store, client, args.clearance_token_id)
        if cmd == "login":
            handler.login(args.email, args.password)
            _apply_role_token_override(session_store, args.role_token_id)
            _apply_clearance_token_override(session_store, client, args.clearance_token_id)
        elif cmd == "logout":
            client.logout()
            handler.logout()
        elif cmd == "activate":
            handler.activate(args.username, args.otp, args.password, args.keys_dir)
        elif cmd == "keygen":
            # Reinitialize key_manager with provided dir so keys go there
            km = KeyManager(args.keys_dir)
            session = session_store.load() or {}
            user_label = session.get("email")
            key_dir = _user_key_dir(args.keys_dir, session)
            km.generate(args.password, user_label)
            print_success(f"Keys generated in {key_dir}")
        elif cmd == "upload-vault":
            directory = args.dir or args.keys_dir
            handler.upload_vault(directory, args.password)
        elif cmd == "vault-get":
            vault_get_cmd(args, client)
        elif cmd == "keys-list":
            handler.keys_list()
        elif cmd == "key-get":
            handler.key_get(args.user)
        elif cmd == "users-list":
            handler.users_list()
        elif cmd == "users-create":
            create_user_cmd(args, client)
        elif cmd == "users-delete":
            user_id = resolver(args.user)
            client.delete_user(user_id)
            print_success("User deleted.")
        elif cmd == "users-update-role":
            user_id = resolver(args.user)
            args.user_id = user_id  # for downstream call
            update_role_cmd(args, client)
        elif cmd == "user-info":
            user_info_cmd(args, client)
        elif cmd == "user-update-info":
            user_update_info_cmd(args, client)
        elif cmd == "departments-list":
            handler.departments_list()
        elif cmd == "departments-create":
            create_department_cmd(args, client)
        elif cmd == "departments-delete":
            client.delete_department(args.dept_id)
            print_success("Department deleted.")
        elif cmd == "upload-file":
            upload_file_cmd(args, client, session_store, resolver)
        elif cmd == "transfers-list":
            clearance_token = _resolve_clearance_token(session_store, client, getattr(args, "clearance_token_id", None))
            handler.list_transfers(clearance_token=clearance_token)
        elif cmd == "download-file":
            download_file_cmd(args, client, args.keys_dir, session_store)
        elif cmd == "audit-log":
            handler.audit_log()
        elif cmd == "audit-validate":
            audit_validate_cmd(args, client, args.keys_dir)
        elif cmd == "issue-clearance":
            args.user_id = resolver(args.user)
            issue_clearance_cmd(args, client)
        elif cmd == "revoke-clearance":
            args.user_id = resolver(args.user)
            revoke_clearance_cmd(args, client)
        elif cmd == "get-clearance":
            get_clearance_cmd(args, client, resolver)
        elif cmd == "status":
            handler.status()
        else:
            parser.print_help()
    except CLIError as exc:
        print_error(str(exc))
    except Exception as exc:
        print_error(f"Unexpected error: {exc}")


if __name__ == "__main__":
    main()
