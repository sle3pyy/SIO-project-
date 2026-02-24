"""
Interactive SecureShare CLI entrypoint with a styled menu interface.
"""

from __future__ import annotations

import json
import jwt
from pathlib import Path
from getpass import getpass

from api_client import ApiClient
from commands import CommandHandler
from config import DEFAULT_BASE_URL, KEYS_DIR
from key_manager import KeyManager
from session_store import SessionStore
from exceptions import CLIError
from theme import (
    console,
    print_banner,
    print_success,
    print_error,
    print_warning,
    print_info,
    print_header,
    create_panel,
    create_table,
    format_role,
    get_prompt,
)
from rich.table import Table
from rich.text import Text
from rich.columns import Columns


class CLIApp:
    """Interactive menu-driven CLI."""

    def __init__(self) -> None:
        self.session_store = SessionStore()
        self.key_manager = KeyManager(KEYS_DIR)
        self.base_url = DEFAULT_BASE_URL
        self.client = ApiClient(self.base_url, self.session_store)
        self.handler = CommandHandler(self.session_store, self.key_manager, self.client)

    def _resolve_clearance_token(self) -> str | None:
        clearance_input = get_prompt("Clearance token ID to use (optional)")
        if not clearance_input:
            return None
        try:
            token_id = int(clearance_input)
        except ValueError:
            print_error("Invalid clearance token id.")
            return None
        session = self.session_store.load() or {}
        if not session.get("user_id"):
            print_error("No stored session; cannot resolve clearance token.")
            return None
        try:
            token = self.client.get_clearance(session["user_id"], token_id)
            return json.dumps(token)
        except CLIError as exc:
            if "404" in str(exc):
                active = self.client.get_clearance(session["user_id"])
                active_id = active.get("id", "unknown")
                print_warning(f"No clearance token {token_id} found. Using active token {active_id} instead.")
                return json.dumps(active)
            print_error(str(exc))
            return None

    def run(self) -> None:
        console.clear()
        print_banner()
        console.print(f"[dim]Server: {self.base_url}[/dim]\n")
        
        while True:
            try:
                session = self.session_store.load()
                if session:
                    self._menu_authenticated(session)
                else:
                    self._menu_unauthenticated()
            except CLIError as e:
                print_error(str(e))
            except KeyboardInterrupt:
                console.print("\n[dim]Exiting...[/dim]")
                raise SystemExit(0)
            except Exception as e:
                print_error(f"Unexpected error: {e}")

    def _menu_unauthenticated(self) -> None:
        console.print()
        panel_content = Text()
        panel_content.append("  1", style="cyan bold")
        panel_content.append("  Login\n", style="white")
        panel_content.append("  q", style="cyan bold")
        panel_content.append("  Quit", style="white")
        
        panel = create_panel(
            panel_content,
            title="[dim]No Active Session[/dim]",
        )
        console.print(panel)
        
        choice = get_prompt("Select option")
        if choice == "1":
            self.handler.login(None, None)
        elif choice == "q":
            raise SystemExit(0)
        else:
            print_warning("Invalid choice.")

    def _menu_authenticated(self, session: dict) -> None:
        # Decode role from token to filter menu, respecting any override
        role = None
        email = session.get("email", "Unknown")
        role_override_id = session.get("role_token_override")
        try:
            payload = jwt.decode(session.get("token", ""), options={"verify_signature": False})
            role_tokens = payload.get("role_tokens") or []
            
            # If user has selected a specific role token, use that
            role_payload = None
            if role_override_id is not None:
                role_payload = next(
                    (t for t in role_tokens if isinstance(t, dict) and t.get("id") == role_override_id),
                    None
                )
            
            # Fall back to first token or legacy format
            if not role_payload and role_tokens:
                role_payload = role_tokens[0]
            if not role_payload:
                role_payload = payload.get("role_token")
            
            role = role_payload.get("role") if isinstance(role_payload, dict) else payload.get("base_role")
        except Exception:
            pass

        console.print()
        
        # Display session info bar
        role_text = format_role(role)
        session_info = Text()
        session_info.append("  User: ", style="dim")
        session_info.append(f"{email}", style="white")
        session_info.append("  │  Role: ", style="dim")
        session_info.append_text(role_text)
        console.print(create_panel(session_info, title=None))
        console.print()

        # Build menu groups dynamically based on current role
        menu_groups = self._build_role_menu(role)

        # Render menu groups
        self._render_menu(menu_groups)
        
        choice = get_prompt("Select option")
        self._handle_choice(choice, role)

    def _build_role_menu(self, role: str | None) -> list:
        """
        Build menu groups dynamically based on the user's current role.
        Only shows options the user is authorized to use.
        """
        menu_groups = []
        
        # === Account (always visible) ===
        account_items = [
            ("1", "Status", "View session details"),
            ("9", "Switch Role", "Choose which role token to use"),
            ("c", "Switch Clearance", "Choose which clearance token to use"),
            ("0", "Logout", "End session"),
            ("q", "Quit", "Exit application"),
        ]
        menu_groups.append(("Account", account_items))
        
        # === Keys (all authenticated users) ===
        keys_items = [
            ("2", "Keygen", "Generate new keypair"),
            ("3", "Upload Vault", "Upload encrypted keys"),
            ("4", "List Keys", "View public keys"),
            ("5", "Get Key", "Get user's public key"),
        ]
        menu_groups.append(("Keys", keys_items))
        
        # === Files (all authenticated users with clearance) ===
        files_items = [
            ("6", "Upload File", "Create encrypted transfer"),
            ("7", "My Transfers", "List your transfers"),
            ("8", "Download", "Download & decrypt file"),
        ]
        menu_groups.append(("Files", files_items))
        
        # === Administration (ADMINISTRATOR only, some for SECURITY_OFFICER) ===
        if role in ("ADMINISTRATOR", "SECURITY_OFFICER"):
            admin_items = [
                ("10", "List Users", "View all users"),
            ]
            if role == "ADMINISTRATOR":
                admin_items.extend([
                    ("11", "Create User", "Add new user"),
                    ("13", "Delete User", "Remove user"),
                    ("14", "List Depts", "View departments"),
                    ("15", "Create Dept", "Add department"),
                    ("16", "Delete Dept", "Remove department"),
                ])
            if role in ("ADMINISTRATOR", "SECURITY_OFFICER"):
                admin_items.append(("12", "Update Role", "Change user role"))
            menu_groups.append(("Administration", admin_items))
        
        # === Security (SECURITY_OFFICER for issue/revoke, all can view own) ===
        security_items = []
        if role == "SECURITY_OFFICER":
            security_items.extend([
                ("17", "Issue Clearance", "Grant security clearance"),
                ("18", "Revoke Clearance", "Revoke clearance token"),
            ])
        # All authenticated users can view clearances
        security_items.append(("19", "View Clearance", "View a user's clearance"))
        menu_groups.append(("Security", security_items))
        
        # === Audit (AUDITOR only) ===
        if role == "AUDITOR":
            audit_items = [
                ("20", "View Audit Log", "Display hash chain log"),
                ("21", "Validate Entry", "Sign audit entry"),
            ]
            menu_groups.append(("Audit", audit_items))
        
        # === Trusted Officer Override (TRUSTED_OFFICER) ===
        if role == "TRUSTED_OFFICER":
            trusted_items = [
                ("t", "Override Info", "View Trusted Officer capabilities"),
            ]
            menu_groups.append(("Trusted Access", trusted_items))
        
        return menu_groups

    def _render_menu(self, menu_groups: list) -> None:
        """Render menu groups in a clean layout."""
        for group_name, items in menu_groups:
            console.print(f"[header]─── {group_name} ───[/header]")
            
            table = Table(show_header=False, box=None, padding=(0, 2), expand=False)
            table.add_column("Key", style="cyan bold", width=4)
            table.add_column("Command", style="white", width=16)
            table.add_column("Description", style="dim")
            
            for key, name, desc in items:
                table.add_row(key, name, desc)
            
            console.print(table)
            console.print()

    def _handle_choice(self, choice: str, role: str | None) -> None:
        """Handle menu selection."""
        choice = choice.strip().lower()
        
        # All handlers mapped; server will reject unauthorized actions
        handlers = {
            # Account
            "1": self.handler.status,
            "9": self._select_role_token,
            "c": self._select_clearance_token,
            "0": self.handler.logout,
            "q": lambda: exit(0),
            # Keys
            "2": lambda: self.handler.keygen(None),
            "3": self._upload_vault_wrapper,
            "4": self.handler.keys_list,
            "5": self._get_key_wrapper,
            # Files
            "6": self.handler.upload_file,
            "7": lambda: self.handler.list_transfers(clearance_token=self._resolve_clearance_token()),
            "8": self._download_file_wrapper,
            # Administration
            "10": self.handler.users_list,
            "11": self.handler.users_create,
            "12": self.handler.users_update_role,
            "13": self.handler.users_delete,
            "14": self.handler.departments_list,
            "15": self.handler.department_create,
            "16": self.handler.department_delete,
            # Security
            "17": self.handler.issue_clearance,
            "18": self.handler.revoke_clearance,
            "19": self._user_clearance_wrapper,
            # Audit
            "20": self.handler.audit_log,
            "21": self.handler.audit_validate,
            # Trusted Officer
            "t": self._show_trusted_officer_info,
        }
        handler = handlers.get(choice)
        if handler:
            console.print()
            handler()
        else:
            print_warning("Invalid option.")

    # --- Wrapper helpers ---
    def _upload_vault_wrapper(self):
        dir_input = get_prompt(f"Directory for PEMs (default: {KEYS_DIR})") or None
        directory = Path(dir_input) if dir_input else None
        self.handler.upload_vault(directory, None)

    def _get_key_wrapper(self):
        user_input = get_prompt("User ID or username")
        try:
            self.handler.key_get(user_input)
        except Exception as exc:
            print_error(str(exc))

    def _download_file_wrapper(self):
        link = get_prompt("Full download link")
        if not link:
            print_error("Link is required.")
            return
        clearance_token = self._resolve_clearance_token()
        self.handler.download_file(link, clearance_token=clearance_token)

    def _user_clearance_wrapper(self):
        self.handler.user_clearance()

    def _show_trusted_officer_info(self):
        """Display information about Trusted Officer capabilities."""
        info = """
[bold cyan]Trusted Officer Capabilities[/bold cyan]

As a Trusted Officer, you can bypass Bell-LaPadula MLS restrictions 
when providing a valid justification.

[bold]Override Capabilities:[/bold]
  • Read files above your clearance level (bypasses "No Read Up")
  • Write files below your clearance level (bypasses "No Write Down")
  • Access files in departments outside your authorization

[bold yellow]Important:[/bold yellow]
  • Every override action is [bold]logged with your justification[/bold]
  • Use only for legitimate operational needs
  • Justification is mandatory and auditable

[bold]How to use:[/bold]
  When uploading or downloading files, you will be prompted for an
  "Override justification" - provide a reason to bypass MLS checks.
"""
        console.print(create_panel(info.strip(), title="[bold]Trusted Officer[/bold]"))

    def _select_role_token(self):
        """Allow user to pick which role token to send via X-Role-Token."""
        session = self.session_store.load() or {}
        tokens = []
        token = session.get("token")
        if token:
            try:
                payload = jwt.decode(token, options={"verify_signature": False})
                tokens = payload.get("role_tokens") or []
            except Exception:
                tokens = []
        if not tokens:
            print_warning("No role tokens stored in session. Re-login to refresh.")
            return

        table = create_table("Role Tokens")
        table.add_column("ID", style="cyan", justify="right")
        table.add_column("Role", style="white")
        table.add_column("Expires", style="dim")
        table.add_column("Justification", style="dim", overflow="fold")
        for tok in tokens:
            if not isinstance(tok, dict):
                continue
            table.add_row(
                str(tok.get("id", "?")),
                str(tok.get("role", "?")),
                str(tok.get("expires_at", "?")),
                str(tok.get("justification", "") or "-"),
            )
        console.print(table)

        choice = get_prompt("Enter role token ID to use (or 'c' to clear override)")
        choice = choice.strip().lower()
        if choice in ("c", "clear", "none"):
            self.session_store.update_role_token_override(None)
            print_success("Role token override cleared; default will be used.")
            return
        try:
            token_id = int(choice)
        except ValueError:
            print_warning("Invalid token id.")
            return
        match = next((t for t in tokens if isinstance(t, dict) and t.get("id") == token_id), None)
        if not match:
            print_warning(f"Role token id {token_id} not found.")
            return
        self.session_store.update_role_token_override(token_id)
        print_success(f"Using role token {token_id} ({match.get('role')}).")

    def _select_clearance_token(self):
        """Allow user to pick which clearance token to send via X-Clearance-Token."""
        session = self.session_store.load() or {}
        tokens = []
        token = session.get("token")
        if token:
            try:
                payload = jwt.decode(token, options={"verify_signature": False})
                tokens = payload.get("clearance_tokens") or []
            except Exception:
                tokens = []
        if not tokens:
            print_warning("No clearance tokens stored in session. Re-login to refresh.")
            return

        table = create_table("Clearance Tokens")
        table.add_column("ID", style="cyan", justify="right")
        table.add_column("Level", style="white")
        table.add_column("Departments", style="dim")
        table.add_column("Expires", style="dim")
        for tok in tokens:
            if not isinstance(tok, dict):
                continue
            table.add_row(
                str(tok.get("id", "?")),
                str(tok.get("clearance_level", "?")),
                str(tok.get("authorized_departments", [])),
                str(tok.get("expires_at", "?")),
            )
        console.print(table)

        choice = get_prompt("Enter clearance token ID to use (or 'c' to clear override)")
        choice = choice.strip().lower()
        if choice in ("c", "clear", "none"):
            self.session_store.update_clearance_token_override(None)
            print_success("Clearance token override cleared; default will be used.")
            return
        try:
            token_id = int(choice)
        except ValueError:
            print_warning("Invalid token id.")
            return
        match = next((t for t in tokens if isinstance(t, dict) and t.get("id") == token_id), None)
        if not match:
            print_warning(f"Clearance token id {token_id} not found.")
            return
        self.session_store.update_clearance_token_override(token_id)
        print_success(f"Using clearance token {token_id} ({match.get('clearance_level')}).")


def main() -> None:
    CLIApp().run()


if __name__ == "__main__":
    main()
