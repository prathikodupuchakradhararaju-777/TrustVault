"""Document storage model using PostgreSQL binary storage."""
import uuid
from django.conf import settings
from django.db import models


class Document(models.Model):
    """Confidential document owned by a user and stored privately in PostgreSQL."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        related_name="owned_documents",
    )
    title = models.CharField(max_length=200)
    description = models.TextField(blank=True, default="", max_length=2000)
    original_filename = models.CharField(max_length=255)
    file_extension = models.CharField(max_length=16, db_index=True)
    mime_type = models.CharField(max_length=128)
    file_size = models.BigIntegerField()
    file_content = models.BinaryField()
    file_sha256 = models.CharField(max_length=64)
    page_count = models.PositiveIntegerField(default=1)
    is_deleted = models.BooleanField(default=False, db_index=True)
    deleted_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        db_table = "documents_document"
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["owner", "is_deleted", "-created_at"], name="idx_doc_owner_active"),
            models.Index(fields=["file_extension", "is_deleted"], name="idx_doc_ext_active"),
        ]
        constraints = [
            models.CheckConstraint(condition=models.Q(file_size__gte=0), name="chk_doc_size_nonneg"),
            models.CheckConstraint(condition=models.Q(page_count__gte=1), name="chk_doc_pages_pos"),
        ]

    def __str__(self) -> str:
        return f"{self.title} ({self.id})"
