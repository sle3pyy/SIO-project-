"""
Role utilities to derive an effective role from role tokens.
"""

from app.models.user import User


def get_effective_role(user: User | None):
    """
    Prefer the role from an attached active role token.
    Only fall back to ADMINISTRATOR from the bootstrap column; other
    column roles are ignored to enforce token-based roles.
    """
    if not user:
        return None
    token = getattr(user, "active_role_token", None)
    if token and getattr(token, "role", None):
        return token.role
    # Only trust the column for the immutable bootstrap admin
    if getattr(user, "role", None) == "ADMINISTRATOR":
        return "ADMINISTRATOR"
    if hasattr(user, "role") and hasattr(user.role, "value") and user.role.value == "ADMINISTRATOR":
        return "ADMINISTRATOR"
    return None
