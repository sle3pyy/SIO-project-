"""
Rich theme and styled output helpers for SecureShare CLI.
Minimal monochrome theme with accent color.
"""

from rich.console import Console
from rich.theme import Theme
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.style import Style
from rich.box import ROUNDED, SIMPLE, DOUBLE

# Minimal theme: grayscale base with cyan accent
SECURESHARE_THEME = Theme({
    "info": "dim cyan",
    "success": "bold green",
    "warning": "bold yellow", 
    "error": "bold red",
    "accent": "cyan",
    "muted": "dim white",
    "highlight": "bold white",
    "header": "bold cyan",
    "key": "dim cyan",
    "value": "white",
    "role.admin": "bold magenta",
    "role.security": "bold blue",
    "role.trusted": "bold yellow",
    "role.user": "white",
    "role.auditor": "bold cyan",
    "classification.top_secret": "bold red",
    "classification.secret": "bold yellow",
    "classification.confidential": "bold blue",
    "classification.unclassified": "dim white",
})

# Shared console instance
console = Console(theme=SECURESHARE_THEME)


def print_banner():
    """Display the app banner/header."""
    banner = Text()
    banner.append("╔═══════════════════════════════════════╗\n", style="dim cyan")
    banner.append("║", style="dim cyan")
    banner.append("         S E C U R E S H A R E         ", style="bold white")
    banner.append("║\n", style="dim cyan")
    banner.append("║", style="dim cyan")
    banner.append("       Secure File Transfer CLI        ", style="dim white")
    banner.append("║\n", style="dim cyan")
    banner.append("╚═══════════════════════════════════════╝", style="dim cyan")
    console.print(banner)


def print_success(message: str):
    """Print a success message."""
    console.print(f"[success]✓[/success] {message}")


def print_error(message: str):
    """Print an error message."""
    console.print(f"[error]✗[/error] {message}")


def print_warning(message: str):
    """Print a warning message."""
    console.print(f"[warning]![/warning] {message}")


def print_info(message: str):
    """Print an info message."""
    console.print(f"[info]›[/info] {message}")


def print_header(title: str):
    """Print a section header."""
    console.print(f"\n[header]─── {title} ───[/header]")


def create_table(title: str = None, show_header: bool = True) -> Table:
    """Create a styled table."""
    return Table(
        title=title,
        show_header=show_header,
        header_style="bold cyan",
        border_style="dim cyan",
        box=ROUNDED,
        row_styles=["", "dim"],
    )


def create_panel(content, title: str = None, subtitle: str = None) -> Panel:
    """Create a styled panel."""
    return Panel(
        content,
        title=title,
        subtitle=subtitle,
        border_style="dim cyan",
        box=ROUNDED,
        padding=(0, 1),
    )


def format_role(role: str) -> Text:
    """Format a role with appropriate color."""
    role_upper = (role or "").upper()
    style_map = {
        "ADMINISTRATOR": "role.admin",
        "SECURITY_OFFICER": "role.security",
        "TRUSTED_OFFICER": "role.trusted",
        "USER": "role.user",
        "AUDITOR": "role.auditor",
    }
    style = style_map.get(role_upper, "white")
    return Text(role or "N/A", style=style)


def format_classification(level: str) -> Text:
    """Format a classification level with appropriate color."""
    level_upper = (level or "").upper()
    style_map = {
        "TOP_SECRET": "classification.top_secret",
        "SECRET": "classification.secret",
        "CONFIDENTIAL": "classification.confidential",
        "UNCLASSIFIED": "classification.unclassified",
    }
    style = style_map.get(level_upper, "white")
    return Text(level or "N/A", style=style)


def styled_prompt(prompt_text: str) -> str:
    """Return a styled prompt string for input()."""
    return f"[accent]›[/accent] {prompt_text}: "


def get_prompt(prompt_text: str) -> str:
    """Get styled user input."""
    console.print(f"[accent]›[/accent] {prompt_text}: ", end="")
    return input()


def confirm(prompt_text: str, default: bool = False) -> bool:
    """Ask for confirmation with styled prompt."""
    hint = "[Y/n]" if default else "[y/N]"
    console.print(f"[warning]?[/warning] {prompt_text} {hint}: ", end="")
    response = input().strip().lower()
    if not response:
        return default
    return response in ("y", "yes")

