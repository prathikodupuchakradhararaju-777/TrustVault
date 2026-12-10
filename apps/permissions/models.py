"""Document sharing and permission database model."""
import uuid
from django.conf import settings
from django.db import models

from apps.documents.models import Document


class DocumentPermission(models.Model):
    """Per-recipient sharing grant with immediate revocation state."""

    class PermissionLevel(models.TextChoices):
        VIEW = "VIEW", "View Only"
        DOWNLOAD = "DOWNLOAD", "View & Download"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    document = models.ForeignKey(Document, on_delete=models.CASCADE, related_name="permissions")
    recipient = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="received_permissions",
    )
    permission_level = models.CharField(max_length=16, choices=PermissionLevel.choices)
    granted_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        related_name="granted_permissions",
    )
    granted_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    is_revoked = models.BooleanField(default=False, db_index=True)
    revoked_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = "permissions_documentpermission"
        ordering = ["-granted_at"]
        constraints = [
            models.UniqueConstraint(
                fields=["document", "recipient"],
                name="uq_document_recipient_permission",
            ),
            models.CheckConstraint(
                condition=models.Q(permission_level__in=["VIEW", "DOWNLOAD"]),
                name="chk_permission_level_valid",
            ),
        ]
        indexes = [
            models.Index(fields=["recipient", "is_revoked"], name="idx_perm_recip_active"),
            models.Index(fields=["document", "is_revoked"], name="idx_perm_doc_active"),
        ]

    def __str__(self) -> str:
        status = "REVOKED" if self.is_revoked else self.permission_level
        return f"{self.document_id} -> {self.recipient_id} ({status})"
