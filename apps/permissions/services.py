"""Centralized server-side document authorization, sharing, and revocation services."""
from dataclasses import dataclass
from enum import Enum
import hashlib

from django.db import transaction
from django.utils import timezone

from apps.accounts.models import User
from apps.audit.models import AuditAction, AuditOutcome
from apps.audit.services import record_audit_event
from apps.documents.models import Document
from apps.documents.preview import PreviewRenderError, render_safe_preview_page
from apps.permissions.models import DocumentPermission


class DocumentAction(str, Enum):
    VIEW = "VIEW"
    DOWNLOAD = "DOWNLOAD"
    MANAGE = "MANAGE"


@dataclass(frozen=True)
class AuthorizationResult:
    allowed: bool
    status_code: int
    reason: str = ""
    document: Document | None = None
    permission_level: str | None = None
    is_owner: bool = False


@dataclass(frozen=True)
class OperationResult:
    ok: bool
    status_code: int
    message: str
    permission: DocumentPermission | None = None


def _default_audit_action(required_action: DocumentAction) -> str:
    if required_action == DocumentAction.DOWNLOAD:
        return AuditAction.DOWNLOAD
    if required_action == DocumentAction.VIEW:
        return AuditAction.VIEW
    return AuditAction.SHARE


def _evaluate_access_locked(
    *,
    user: User,
    document_id,
    required_action: DocumentAction,
    request_id: str,
    audit_action_on_deny: str | None,
) -> AuthorizationResult:
    """Evaluate object-level access while holding Document row lock inside transaction.atomic()."""
    doc = (
        Document.objects.select_for_update()
        .select_related("owner")
        .filter(id=document_id, is_deleted=False)
        .first()
    )
    deny_action = audit_action_on_deny or _default_audit_action(required_action)

    if doc is None:
        record_audit_event(
            actor=user,
            action=deny_action,
            outcome=AuditOutcome.DENIED,
            document_id=document_id,
            request_id=request_id,
            detail="Document not found or deleted",
        )
        return AuthorizationResult(
            allowed=False,
            status_code=404,
            reason="Document not found or access denied.",
        )

    if doc.owner_id == user.id:
        return AuthorizationResult(
            allowed=True,
            status_code=200,
            document=doc,
            permission_level="OWNER",
            is_owner=True,
        )

    # G4: Administrators do NOT bypass document-content authorization
    perm = DocumentPermission.objects.filter(
        document=doc,
        recipient=user,
        is_revoked=False,
    ).first()

    if perm is None:
        record_audit_event(
            actor=user,
            action=deny_action,
            outcome=AuditOutcome.DENIED,
            document_id=doc.id,
            request_id=request_id,
            detail="Access denied: no active permission for user",
        )
        return AuthorizationResult(
            allowed=False,
            status_code=404,
            reason="Document not found or access denied.",
        )

    if required_action == DocumentAction.MANAGE:
        record_audit_event(
            actor=user,
            action=deny_action,
            outcome=AuditOutcome.DENIED,
            document_id=doc.id,
            request_id=request_id,
            detail=f"Recipient with {perm.permission_level} permission attempted owner-only operation",
        )
        return AuthorizationResult(
            allowed=False,
            status_code=403,
            reason="Only the document owner can perform this management action.",
        )

    if (
        required_action == DocumentAction.DOWNLOAD
        and perm.permission_level != DocumentPermission.PermissionLevel.DOWNLOAD
    ):
        record_audit_event(
            actor=user,
            action=AuditAction.DOWNLOAD,
            outcome=AuditOutcome.DENIED,
            document_id=doc.id,
            request_id=request_id,
            detail="View-only recipient attempted download",
        )
        return AuthorizationResult(
            allowed=False,
            status_code=403,
            reason="Your View Only permission does not permit downloading this document.",
        )

    return AuthorizationResult(
        allowed=True,
        status_code=200,
        document=doc,
        permission_level=perm.permission_level,
        is_owner=False,
    )


@transaction.atomic
def authorize_document_action(
    *,
    user: User,
    document_id,
    required_action: DocumentAction,
    request_id: str = "",
    audit_action_on_deny: str | None = None,
    log_success: bool = False,
    success_audit_action: str | None = None,
    success_detail: str = "",
) -> AuthorizationResult:
    """Centralized, transactionally locked document authorization decision."""
    if not user or not user.is_authenticated or not user.is_active:
        return AuthorizationResult(allowed=False, status_code=401, reason="Authentication required.")

    result = _evaluate_access_locked(
        user=user,
        document_id=document_id,
        required_action=required_action,
        request_id=request_id,
        audit_action_on_deny=audit_action_on_deny,
    )
    if result.allowed and log_success and success_audit_action:
        record_audit_event(
            actor=user,
            action=success_audit_action,
            outcome=AuditOutcome.SUCCESS,
            document_id=result.document.id,
            request_id=request_id,
            detail=success_detail,
        )
    return result


@transaction.atomic
def authorize_and_fetch_download(
    *,
    user: User,
    document_id,
    request_id: str = "",
) -> tuple[AuthorizationResult, bytes | None]:
    """Atomically verify DOWNLOAD authorization, verify SHA-256, log audit, and read bytes."""
    result = _evaluate_access_locked(
        user=user,
        document_id=document_id,
        required_action=DocumentAction.DOWNLOAD,
        request_id=request_id,
        audit_action_on_deny=AuditAction.DOWNLOAD,
    )
    if not result.allowed or result.document is None:
        return result, None

    raw_bytes = bytes(result.document.file_content)
    if not raw_bytes or hashlib.sha256(raw_bytes).hexdigest() != result.document.file_sha256:
        raise PreviewRenderError("Document integrity check failed during download.")

    record_audit_event(
        actor=user,
        action=AuditAction.DOWNLOAD,
        outcome=AuditOutcome.SUCCESS,
        document_id=result.document.id,
        request_id=request_id,
        detail=f"Downloaded original file ({result.permission_level})",
    )
    return result, raw_bytes


@transaction.atomic
def authorize_and_render_preview_page(
    *,
    user: User,
    document_id,
    page: int,
    request_id: str = "",
) -> tuple[AuthorizationResult, bytes | None, str | None]:
    """Atomically recheck VIEW authorization on every page request and render safe preview."""
    result = _evaluate_access_locked(
        user=user,
        document_id=document_id,
        required_action=DocumentAction.VIEW,
        request_id=request_id,
        audit_action_on_deny=AuditAction.VIEW,
    )
    if not result.allowed or result.document is None:
        return result, None, None

    rendered_bytes, content_type = render_safe_preview_page(
        file_bytes=bytes(result.document.file_content),
        extension=result.document.file_extension,
        expected_sha256=result.document.file_sha256,
        page=page,
    )
    return result, rendered_bytes, content_type


@transaction.atomic
def share_document(
    *,
    actor: User,
    document_id,
    recipient_email: str,
    permission_level: str,
    request_id: str = "",
) -> OperationResult:
    """Owner-only sharing grant with duplicate-sharing and self-sharing prevention."""
    level = (permission_level or "").strip().upper()
    if level not in (DocumentPermission.PermissionLevel.VIEW, DocumentPermission.PermissionLevel.DOWNLOAD):
        return OperationResult(ok=False, status_code=400, message="Permission level must be VIEW or DOWNLOAD.")

    auth_res = _evaluate_access_locked(
        user=actor,
        document_id=document_id,
        required_action=DocumentAction.MANAGE,
        request_id=request_id,
        audit_action_on_deny=AuditAction.SHARE,
    )
    if not auth_res.allowed or auth_res.document is None:
        return OperationResult(ok=False, status_code=auth_res.status_code, message=auth_res.reason)

    doc = auth_res.document
    norm_email = (recipient_email or "").strip().lower()
    if not norm_email:
        return OperationResult(ok=False, status_code=400, message="Recipient email address is required.")

    recipient = User.objects.filter(email=norm_email, is_active=True).first()
    if recipient is None:
        record_audit_event(
            actor=actor,
            action=AuditAction.SHARE,
            outcome=AuditOutcome.FAILURE,
            document_id=doc.id,
            request_id=request_id,
            detail="Share failed: recipient account not found",
        )
        return OperationResult(ok=False, status_code=404, message="No active TrustVault user matches that email address.")

    if recipient.id == actor.id:
        record_audit_event(
            actor=actor,
            action=AuditAction.SHARE,
            outcome=AuditOutcome.FAILURE,
            document_id=doc.id,
            affected_user=recipient,
            request_id=request_id,
            detail="Rejected self-sharing request",
        )
        return OperationResult(ok=False, status_code=400, message="You already own this document; self-sharing is unnecessary.")

    existing = (
        DocumentPermission.objects.select_for_update()
        .filter(document=doc, recipient=recipient)
        .first()
    )
    if existing and not existing.is_revoked:
        record_audit_event(
            actor=actor,
            action=AuditAction.SHARE,
            outcome=AuditOutcome.FAILURE,
            document_id=doc.id,
            affected_user=recipient,
            request_id=request_id,
            detail="Rejected duplicate active share",
        )
        return OperationResult(
            ok=False,
            status_code=409,
            message="This user already has active access. Update their permission level instead.",
        )

    now = timezone.now()
    if existing and existing.is_revoked:
        existing.permission_level = level
        existing.granted_by = actor
        existing.granted_at = now
        existing.is_revoked = False
        existing.revoked_at = None
        existing.save(
            update_fields=["permission_level", "granted_by", "granted_at", "is_revoked", "revoked_at", "updated_at"]
        )
        perm = existing
    else:
        perm = DocumentPermission.objects.create(
            document=doc,
            recipient=recipient,
            permission_level=level,
            granted_by=actor,
        )

    record_audit_event(
        actor=actor,
        action=AuditAction.SHARE,
        outcome=AuditOutcome.SUCCESS,
        document_id=doc.id,
        affected_user=recipient,
        previous_permission=None,
        updated_permission=level,
        request_id=request_id,
        detail=f"Shared document with {recipient.email} ({level})",
    )
    return OperationResult(ok=True, status_code=201, message=f"Access granted to {recipient.email} ({level}).", permission=perm)


@transaction.atomic
def update_permission_level(
    *,
    actor: User,
    document_id,
    target_user_id: int,
    new_permission_level: str,
    request_id: str = "",
) -> OperationResult:
    """Owner-only atomic permission change (e.g., VIEW <-> DOWNLOAD)."""
    level = (new_permission_level or "").strip().upper()
    if level not in (DocumentPermission.PermissionLevel.VIEW, DocumentPermission.PermissionLevel.DOWNLOAD):
        return OperationResult(ok=False, status_code=400, message="Permission level must be VIEW or DOWNLOAD.")

    auth_res = _evaluate_access_locked(
        user=actor,
        document_id=document_id,
        required_action=DocumentAction.MANAGE,
        request_id=request_id,
        audit_action_on_deny=AuditAction.PERMISSION_CHANGE,
    )
    if not auth_res.allowed or auth_res.document is None:
        return OperationResult(ok=False, status_code=auth_res.status_code, message=auth_res.reason)

    doc = auth_res.document
    perm = (
        DocumentPermission.objects.select_for_update()
        .select_related("recipient")
        .filter(document=doc, recipient_id=target_user_id)
        .first()
    )
    if perm is None or perm.is_revoked:
        return OperationResult(ok=False, status_code=404, message="No active sharing permission found for this user.")

    prev_level = perm.permission_level
    if prev_level == level:
        return OperationResult(ok=True, status_code=200, message=f"Permission is already set to {level}.", permission=perm)

    perm.permission_level = level
    perm.save(update_fields=["permission_level", "updated_at"])

    record_audit_event(
        actor=actor,
        action=AuditAction.PERMISSION_CHANGE,
        outcome=AuditOutcome.SUCCESS,
        document_id=doc.id,
        affected_user=perm.recipient,
        previous_permission=prev_level,
        updated_permission=level,
        request_id=request_id,
        detail=f"Changed permission for {perm.recipient.email} from {prev_level} to {level}",
    )
    return OperationResult(
        ok=True,
        status_code=200,
        message=f"Updated permission for {perm.recipient.email} to {level}.",
        permission=perm,
    )


@transaction.atomic
def revoke_permission(
    *,
    actor: User,
    document_id,
    target_user_id: int,
    request_id: str = "",
) -> OperationResult:
    """Owner-only immediate revocation; prevents duplicate successful revoke logs."""
    auth_res = _evaluate_access_locked(
        user=actor,
        document_id=document_id,
        required_action=DocumentAction.MANAGE,
        request_id=request_id,
        audit_action_on_deny=AuditAction.REVOKE,
    )
    if not auth_res.allowed or auth_res.document is None:
        return OperationResult(ok=False, status_code=auth_res.status_code, message=auth_res.reason)

    doc = auth_res.document
    perm = (
        DocumentPermission.objects.select_for_update()
        .select_related("recipient")
        .filter(document=doc, recipient_id=target_user_id)
        .first()
    )
    if perm is None:
        return OperationResult(ok=False, status_code=404, message="Sharing permission record not found.")

    if perm.is_revoked:
        return OperationResult(
            ok=False,
            status_code=409,
            message="Access for this user has already been revoked.",
        )

    prev_level = perm.permission_level
    perm.is_revoked = True
    perm.revoked_at = timezone.now()
    perm.save(update_fields=["is_revoked", "revoked_at", "updated_at"])

    record_audit_event(
        actor=actor,
        action=AuditAction.REVOKE,
        outcome=AuditOutcome.SUCCESS,
        document_id=doc.id,
        affected_user=perm.recipient,
        previous_permission=prev_level,
        updated_permission=None,
        request_id=request_id,
        detail=f"Revoked {prev_level} access from {perm.recipient.email}",
    )
    return OperationResult(
        ok=True,
        status_code=200,
        message=f"Immediately revoked access for {perm.recipient.email}.",
        permission=perm,
    )
