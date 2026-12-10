"""Account, user role, and rate-limiting database models."""
from django.contrib.auth.base_user import AbstractBaseUser, BaseUserManager
from django.db import models


class UserManager(BaseUserManager):
    """Custom manager that enforces safe defaults and normalized emails."""

    def create_user(self, email: str, username: str, password: str | None = None, **extra_fields):
        if not email:
            raise ValueError("Email address is required.")
        if not username:
            raise ValueError("Username is required.")
        normalized_email = self.normalize_email(email).strip().lower()
        # Never accept elevated roles from arbitrary extra_fields on standard registration
        extra_fields.pop("role", None)
        extra_fields.pop("is_superuser", None)
        extra_fields.pop("is_staff", None)
        user = self.model(
            email=normalized_email,
            username=username.strip(),
            role=User.Role.USER,
            **extra_fields,
        )
        if not password:
            raise ValueError("Password is required.")
        user.set_password(password)
        user.save(using=self._db)
        return user

    def create_admin_user(self, email: str, username: str, password: str):
        """Internal helper for creating a restricted Audit Administrator account."""
        normalized_email = self.normalize_email(email).strip().lower()
        user = self.model(
            email=normalized_email,
            username=username.strip(),
            role=User.Role.ADMIN,
            is_active=True,
        )
        user.set_password(password)
        user.save(using=self._db)
        return user


class User(AbstractBaseUser):
    """TrustVault authenticated user."""

    class Role(models.TextChoices):
        USER = "USER", "Standard User"
        ADMIN = "ADMIN", "Audit Administrator"

    username = models.CharField(max_length=100)
    email = models.EmailField(max_length=254, unique=True, db_index=True)
    role = models.CharField(max_length=16, choices=Role.choices, default=Role.USER)
    is_active = models.BooleanField(default=True)
    session_version = models.PositiveIntegerField(default=1)
    created_at = models.DateTimeField(auto_now_add=True)

    objects = UserManager()

    USERNAME_FIELD = "email"
    REQUIRED_FIELDS = ["username"]

    class Meta:
        db_table = "accounts_user"
        constraints = [
            models.CheckConstraint(
                condition=models.Q(role__in=["USER", "ADMIN"]),
                name="chk_accounts_user_role_valid",
            ),
        ]

    @property
    def is_admin(self) -> bool:
        return self.role == self.Role.ADMIN

    def __str__(self) -> str:
        return f"{self.email} ({self.role})"


class LoginRateLimit(models.Model):
    """PostgreSQL-backed sliding-window login brute-force tracker."""

    bucket_key = models.CharField(max_length=128, unique=True, db_index=True)
    failed_count = models.PositiveIntegerField(default=0)
    window_started_at = models.DateTimeField()
    locked_until = models.DateTimeField(null=True, blank=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "accounts_loginratelimit"
