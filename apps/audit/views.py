"""Audit API views (read-only; modification and deletion explicitly rejected)."""
from django.http import HttpRequest, HttpResponse
from django.views.decorators.http import require_http_methods

from apps.audit.models import AuditAction, AuditLog, AuditOutcome
from apps.audit.services import record_audit_event, serialize_audit_entry, verify_audit_integrity
from apps.common.decorators import admin_audit_required, auth_required
from apps.common.http import api_error, api_ok


@require_http_methods(["GET", "POST", "PUT", "PATCH", "DELETE"])
@auth_required
def user_audit_api(request: HttpRequest) -> HttpResponse:
    """Return audit events involving the authenticated user or documents they own."""
    if request.method != "GET":
        record_audit_event(
            actor=request.user,
            action=AuditAction.AUDIT_VIEW,
            outcome=AuditOutcome.DENIED,
            request_id=getattr(request, "request_id", ""),
            detail=f"Rejected attempt to mutate audit logs via HTTP {request.method}",
        )
        return api_error("Audit logs are append-only and cannot be modified or deleted.", status=405, code="immutable")

    from apps.documents.models import Document
    from django.db.models import Q

    owned_ids = list(Document.objects.filter(owner=request.user).values_list("id", flat=True))
    qs = AuditLog.objects.filter(
        Q(actor_id_snapshot=request.user.id)
        | Q(affected_user_id=request.user.id)
        | Q(document_id__in=owned_ids)
    ).order_by("-sequence_number")

    action_filter = (request.GET.get("action") or "").strip().upper()
    outcome_filter = (request.GET.get("outcome") or "").strip().upper()
    if action_filter:
        qs = qs.filter(action=action_filter)
    if outcome_filter:
        qs = qs.filter(outcome=outcome_filter)

    try:
        limit = min(max(int(request.GET.get("limit", 100)), 1), 250)
    except ValueError:
        limit = 100

    entries = [serialize_audit_entry(e) for e in qs[:limit]]
    return api_ok({"events": entries, "count": len(entries)})


@require_http_methods(["GET", "POST", "PUT", "PATCH", "DELETE"])
@auth_required
def document_audit_api(request: HttpRequest, doc_id) -> HttpResponse:
    """Owner-only endpoint for inspecting a specific document's audit trail."""
    if request.method != "GET":
        record_audit_event(
            actor=request.user,
            action=AuditAction.AUDIT_VIEW,
            outcome=AuditOutcome.DENIED,
            document_id=doc_id,
            request_id=getattr(request, "request_id", ""),
            detail=f"Rejected attempt to mutate document audit via HTTP {request.method}",
        )
        return api_error("Audit logs are append-only and cannot be modified or deleted.", status=405, code="immutable")

    from apps.permissions.services import authorize_document_action, DocumentAction

    auth_result = authorize_document_action(
        user=request.user,
        document_id=doc_id,
        required_action=DocumentAction.MANAGE,
        request_id=getattr(request, "request_id", ""),
        audit_action_on_deny=AuditAction.AUDIT_VIEW,
        log_success=False,
    )
    if not auth_result.allowed:
        return api_error(auth_result.reason, status=auth_result.status_code, code="forbidden" if auth_result.status_code == 403 else "not_found")

    entries = [
        serialize_audit_entry(e)
        for e in AuditLog.objects.filter(document_id=doc_id).order_by("-sequence_number")[:200]
    ]
    return api_ok({"document_id": str(doc_id), "events": entries, "count": len(entries)})


@require_http_methods(["GET", "POST", "PUT", "PATCH", "DELETE"])
@admin_audit_required
def admin_audit_api(request: HttpRequest) -> HttpResponse:
    """Restricted administrator endpoint for viewing system-wide security events."""
    if request.method != "GET":
        record_audit_event(
            actor=request.user,
            action=AuditAction.AUDIT_VIEW,
            outcome=AuditOutcome.DENIED,
            request_id=getattr(request, "request_id", ""),
            detail=f"Rejected admin attempt to mutate audit logs via HTTP {request.method}",
        )
        return api_error("Audit logs are append-only and cannot be modified or deleted.", status=405, code="immutable")

    record_audit_event(
        actor=request.user,
        action=AuditAction.AUDIT_VIEW,
        outcome=AuditOutcome.SUCCESS,
        request_id=getattr(request, "request_id", ""),
        detail="Administrator inspected system audit log",
    )

    qs = AuditLog.objects.order_by("-sequence_number")
    action_filter = (request.GET.get("action") or "").strip().upper()
    outcome_filter = (request.GET.get("outcome") or "").strip().upper()
    if action_filter:
        qs = qs.filter(action=action_filter)
    if outcome_filter:
        qs = qs.filter(outcome=outcome_filter)

    try:
        limit = min(max(int(request.GET.get("limit", 150)), 1), 500)
    except ValueError:
        limit = 150

    entries = [serialize_audit_entry(e) for e in qs[:limit]]
    return api_ok({"events": entries, "count": len(entries)})


@require_http_methods(["GET"])
@admin_audit_required
def admin_audit_verify_api(request: HttpRequest) -> HttpResponse:
    """Verify full HMAC-SHA-256 hash chain and external checkpoint integrity."""
    report = verify_audit_integrity(update_state=True)
    record_audit_event(
        actor=request.user,
        action=AuditAction.AUDIT_VIEW,
        outcome=AuditOutcome.SUCCESS,
        request_id=getattr(request, "request_id", ""),
        detail=f"Administrator verified audit integrity: {report['status']}",
    )
    status = 200 if report["valid"] else 409
    return api_ok({"verification": report}, status=status)
