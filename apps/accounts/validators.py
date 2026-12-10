"""Password complexity validation for TrustVault."""
import re
from django.core.exceptions import ValidationError


class PasswordComplexityValidator:
    """Require uppercase, lowercase, numeric, and special character in passwords."""

    def validate(self, password: str, user=None) -> None:
        errors = []
        if not re.search(r"[A-Z]", password):
            errors.append("Password must contain at least one uppercase letter.")
        if not re.search(r"[a-z]", password):
            errors.append("Password must contain at least one lowercase letter.")
        if not re.search(r"\d", password):
            errors.append("Password must contain at least one digit.")
        if not re.search(r"[^A-Za-z0-9]", password):
            errors.append("Password must contain at least one special character.")
        if errors:
            raise ValidationError(errors, code="password_complexity")

    def get_help_text(self) -> str:
        return (
            "Your password must be at least 10 characters long and include uppercase, "
            "lowercase, numeric, and special characters."
        )
