"""Append-only, cryptographically hash-chained audit trail models."""
import uuid
from django.conf import settings
from django.db import models


class AuditAction(models.TextChoices):
    SIGNUP = "SIGNUP", "Sign Up"
    LOGIN = "LOGIN", "Login"
    LOGOUT = "LOGOUT", "Logout"
    UPLOAD = "UPLOAD", "Document Upload"
    SHARE = "SHARE", "Document Share"
    PERMISSION_CHANGE = "PERMISSION_CHANGE", "Permission Change"
    REVOKE = "REVOKE", "Access Revocation"
    VIEW = "VIEW", "Document View"
    DOWNLOAD = "DOWNLOAD", "Document Download"
    DELETE = "DELETE", "Document Delete"
    AUDIT_VIEW = "AUDIT_VIEW", "Audit Log View"
    PASSWORD_CHANGE = "PASSWORD_CHANGE", "Password Change"


class AuditOutcome(models.TextChoices):
    SUCCESS = "SUCCESS", "Success"
    DENIED = "DENIED", "Denied"
    FAILURE = "FAILURE", "Failure"


class AuditLog(models.Model):
    """Immutable append-only audit entry protected by HMAC-SHA-256 hash chaining and DB triggers."""

    sequence_number = models.BigIntegerField(unique=True, db_index=True)
    event_id = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)
    actor = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="audit_logs",
    )
    actor_id_snapshot = models.BigIntegerField(null=True, blank=True, db_index=True)
    actor_identity = models.CharField(max_length=255)
    action = models.CharField(max_length=32, choices=AuditAction.choices, db_index=True)
    outcome = models.CharField(max_length=16, choices=AuditOutcome.choices, db_index=True)
    document_id = models.UUIDField(null=True, blank=True, db_index=True)
    affected_user_id = models.BigIntegerField(null=True, blank=True, db_index=True)
    affected_identity = models.CharField(max_length=255, blank=True, default="")
    previous_permission = models.CharField(max_length=16, null=True, blank=True)
    updated_permission = models.CharField(max_length=16, null=True, blank=True)
    timestamp = models.DateTimeField(db_index=True)
    request_id = models.CharField(max_length=64, blank=True, default="")
    detail = models.CharField(max_length=255, blank=True, default="")
    previous_hash = models.CharField(max_length=64)
    current_hash = models.CharField(max_length=64, unique=True)

    class Meta:
        db_table = "audit_auditlog"
        ordering = ["-sequence_number"]
        indexes = [
            models.Index(fields=["document_id", "-sequence_number"], name="idx_audit_doc_seq"),
            models.Index(fields=["actor_id_snapshot", "-sequence_number"], name="idx_audit_actor_seq"),
            models.Index(fields=["action", "outcome", "-sequence_number"], name="idx_audit_act_out_seq"),
        ]

    def __str__(self) -> str:
        return f"#{self.sequence_number} {self.action} ({self.outcome}) by {self.actor_identity}"


class AuditChainState(models.Model):
    """Singleton row tracking the current head of the audit hash chain under SELECT FOR UPDATE."""

    id = models.SmallIntegerField(primary_key=True, default=1)
    last_sequence = models.BigIntegerField(default=0)
    last_hash = models.CharField(max_length=64, default="0" * 64)
    last_verified_at = models.DateTimeField(null=True, blank=True)
    last_verified_status = models.CharField(max_length=32, default="UNVERIFIED")
    last_verified_detail = models.CharField(max_length=255, blank=True, default="")

    class Meta:
        db_table = "audit_auditchainstate"


class AuditCheckpoint(models.Model):
    """Append-only DB checkpoint mirroring external protected checkpoint snapshots."""

    sequence_number = models.BigIntegerField(db_index=True)
    event_hash = models.CharField(max_length=64)
    checkpoint_hmac = models.CharField(max_length=64)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "audit_auditcheckpoint"
        ordering = ["-sequence_number"]
