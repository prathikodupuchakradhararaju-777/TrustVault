"""HTML page views for public, authenticated dashboard, document viewer, and admin audit pages."""
import json
from django.core.paginator import Paginator
from django.db.models import Q
from django.http import HttpRequest, HttpResponse
from django.shortcuts import redirect, render
from django.views.decorators.http import require_GET

from apps.audit.models import AuditAction, AuditChainState, AuditLog, AuditOutcome
from apps.audit.services import record_audit_event, verify_audit_integrity
from apps.common.decorators import admin_audit_required, auth_required
from apps.documents.models import Document
from apps.permissions.models import DocumentPermission
from apps.permissions.services import DocumentAction, authorize_document_action


def _filter_sort_paginate_docs(request: HttpRequest, rows: list[dict], *, per_page: int = 12):
    q = (request.GET.get("q") or "").strip().lower()
    ext_filter = (request.GET.get("type") or "all").strip().lower()
    perm_filter = (request.GET.get("permission") or "ALL").strip().upper()
    sort_key = (request.GET.get("sort") or "-date").strip().lower()

    if q:
        rows = [
            r
            for r in rows
            if q in r["title"].lower()
            or q in r["description"].lower()
            or q in r["original_filename"].lower()
        ]
    if ext_filter and ext_filter != "all":
        rows = [r for r in rows if r["file_extension"] == ext_filter]
    if perm_filter and perm_filter != "ALL":
        rows = [r for r in rows if r["permission_level"] == perm_filter]

    reverse = sort_key.startswith("-")
    base = sort_key.lstrip("-")
    if base == "name":
        rows.sort(key=lambda r: r["title"].lower(), reverse=reverse)
    elif base == "size":
        rows.sort(key=lambda r: r["file_size"], reverse=reverse)
    else:
        rows.sort(key=lambda r: r["created_at"], reverse=True if sort_key == "-date" else reverse)

    paginator = Paginator(rows, per_page)
    page_obj = paginator.get_page(request.GET.get("page", 1))
    return page_obj, {
        "q": request.GET.get("q", ""),
        "type": ext_filter,
        "permission": perm_filter,
        "sort": sort_key,
    }


@require_GET
def landing_page(request: HttpRequest) -> HttpResponse:
    if request.user.is_authenticated:
        return redirect("/dashboard/")
    return render(request, "public/landing.html")


@require_GET
@auth_required
def overview_dashboard(request: HttpRequest) -> HttpResponse:
    user = request.user
    owned_qs = Document.objects.filter(owner=user, is_deleted=False).order_by("-created_at")
    shared_with_me_qs = (
        DocumentPermission.objects.select_related("document", "document__owner")
        .filter(recipient=user, is_revoked=False, document__is_deleted=False)
        .order_by("-granted_at")
    )
    active_shares_by_me_qs = DocumentPermission.objects.filter(
        document__owner=user,
        document__is_deleted=False,
        is_revoked=False,
    )

    owned_count = owned_qs.count()
    shared_with_me_count = shared_with_me_qs.count()
    shared_by_me_doc_count = active_shares_by_me_qs.values("document_id").distinct().count()
    active_permissions_count = active_shares_by_me_qs.count()

    owned_ids = list(owned_qs.values_list("id", flat=True))
    recent_doc_activity = AuditLog.objects.filter(
        Q(document_id__in=owned_ids) | Q(actor_id_snapshot=user.id, document_id__isnull=False)
    ).order_by("-sequence_number")[:8]

    recent_security_activity = AuditLog.objects.filter(
        Q(actor_id_snapshot=user.id) | Q(affected_user_id=user.id)
    ).order_by("-sequence_number")[:8]

    recent_documents = [
        {
            "id": d.id,
            "title": d.title,
            "original_filename": d.original_filename,
            "file_extension": d.file_extension,
            "file_size": d.file_size,
            "permission_level": "OWNER",
            "created_at": d.created_at,
        }
        for d in owned_qs[:5]
    ]

    return render(
        request,
        "dashboard/overview.html",
        {
            "stats": {
                "owned_count": owned_count,
                "shared_with_me_count": shared_with_me_count,
                "shared_by_me_doc_count": shared_by_me_doc_count,
                "active_permissions_count": active_permissions_count,
            },
            "recent_documents": recent_documents,
            "recent_doc_activity": recent_doc_activity,
            "recent_security_activity": recent_security_activity,
        },
    )


@require_GET
@auth_required
def my_documents_page(request: HttpRequest) -> HttpResponse:
    owned_docs = Document.objects.filter(owner=request.user, is_deleted=False).order_by("-created_at")
    active_counts = {}
    for doc_id in DocumentPermission.objects.filter(
        document__owner=request.user, is_revoked=False
    ).values_list("document_id", flat=True):
        active_counts[doc_id] = active_counts.get(doc_id, 0) + 1

    rows = [
        {
            "id": d.id,
            "title": d.title,
            "description": d.description,
            "original_filename": d.original_filename,
            "file_extension": d.file_extension,
            "file_size": d.file_size,
            "page_count": d.page_count,
            "permission_level": "OWNER",
            "share_count": active_counts.get(d.id, 0),
            "created_at": d.created_at,
        }
        for d in owned_docs
    ]
    page_obj, filters = _filter_sort_paginate_docs(request, rows)
    return render(
        request,
        "dashboard/my_documents.html",
        {"page_obj": page_obj, "filters": filters},
    )


@require_GET
@auth_required
def shared_with_me_page(request: HttpRequest) -> HttpResponse:
    perms = (
        DocumentPermission.objects.select_related("document", "document__owner")
        .filter(recipient=request.user, is_revoked=False, document__is_deleted=False)
        .order_by("-granted_at")
    )
    rows = [
        {
            "id": p.document.id,
            "title": p.document.title,
            "description": p.document.description,
            "original_filename": p.document.original_filename,
            "file_extension": p.document.file_extension,
            "file_size": p.document.file_size,
            "page_count": p.document.page_count,
            "owner_email": p.document.owner.email,
            "owner_username": p.document.owner.username,
            "permission_level": p.permission_level,
            "granted_at": p.granted_at,
            "created_at": p.document.created_at,
        }
        for p in perms
    ]
    page_obj, filters = _filter_sort_paginate_docs(request, rows)
    return render(
        request,
        "dashboard/shared_with_me.html",
        {"page_obj": page_obj, "filters": filters},
    )


@require_GET
@auth_required
def upload_document_page(request: HttpRequest) -> HttpResponse:
    from django.conf import settings

    return render(
        request,
        "dashboard/upload.html",
        {"max_upload_mb": settings.MAX_UPLOAD_BYTES // (1024 * 1024)},
    )


@require_GET
@auth_required
def document_details_page(request: HttpRequest, doc_id) -> HttpResponse:
    auth_res = authorize_document_action(
        user=request.user,
        document_id=doc_id,
        required_action=DocumentAction.VIEW,
        request_id=getattr(request, "request_id", ""),
        audit_action_on_deny=AuditAction.VIEW,
        log_success=False,
    )
    if not auth_res.allowed or auth_res.document is None:
        template = "public/403.html" if auth_res.status_code == 403 else "public/404.html"
        return render(request, template, status=auth_res.status_code)

    doc = auth_res.document
    active_shares = []
    doc_audits = []
    if auth_res.is_owner:
        active_shares = list(
            DocumentPermission.objects.select_related("recipient")
            .filter(document=doc)
            .order_by("is_revoked", "-granted_at")
        )
        doc_audits = list(AuditLog.objects.filter(document_id=doc.id).order_by("-sequence_number")[:25])

    return render(
        request,
        "dashboard/document_details.html",
        {
            "doc": doc,
            "permission_level": auth_res.permission_level,
            "is_owner": auth_res.is_owner,
            "can_download": auth_res.is_owner or auth_res.permission_level == DocumentPermission.PermissionLevel.DOWNLOAD,
            "active_shares": active_shares,
            "doc_audits": doc_audits,
        },
    )


@require_GET
@auth_required
def document_viewer_page(request: HttpRequest, doc_id) -> HttpResponse:
    """Secure viewer shell; logs one VIEW event and loads safe server-rendered preview pages."""
    auth_res = authorize_document_action(
        user=request.user,
        document_id=doc_id,
        required_action=DocumentAction.VIEW,
        request_id=getattr(request, "request_id", ""),
        audit_action_on_deny=AuditAction.VIEW,
        log_success=True,
        success_audit_action=AuditAction.VIEW,
        success_detail="Opened secure document viewer",
    )
    if not auth_res.allowed or auth_res.document is None:
        template = "public/403.html" if auth_res.status_code == 403 else "public/404.html"
        return render(request, template, status=auth_res.status_code)

    doc = auth_res.document
    viewer_config = {
        "documentId": str(doc.id),
        "extension": doc.file_extension,
        "pageCount": doc.page_count,
        "permissionLevel": auth_res.permission_level,
        "canDownload": auth_res.is_owner
        or auth_res.permission_level == DocumentPermission.PermissionLevel.DOWNLOAD,
    }
    return render(
        request,
        "dashboard/viewer.html",
        {
            "doc": doc,
            "permission_level": auth_res.permission_level,
            "is_owner": auth_res.is_owner,
            "can_download": auth_res.is_owner
            or auth_res.permission_level == DocumentPermission.PermissionLevel.DOWNLOAD,
            "viewer_config": viewer_config,
        },
    )


@require_GET
@auth_required
def document_sharing_page(request: HttpRequest, doc_id) -> HttpResponse:
    auth_res = authorize_document_action(
        user=request.user,
        document_id=doc_id,
        required_action=DocumentAction.MANAGE,
        request_id=getattr(request, "request_id", ""),
        audit_action_on_deny=AuditAction.SHARE,
        log_success=False,
    )
    if not auth_res.allowed or auth_res.document is None:
        template = "public/403.html" if auth_res.status_code == 403 else "public/404.html"
        return render(request, template, status=auth_res.status_code)

    permissions = (
        DocumentPermission.objects.select_related("recipient")
        .filter(document=auth_res.document)
        .order_by("is_revoked", "-granted_at")
    )
    return render(
        request,
        "dashboard/sharing.html",
        {"doc": auth_res.document, "permissions": permissions},
    )


@require_GET
@auth_required
def audit_trail_page(request: HttpRequest) -> HttpResponse:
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

    paginator = Paginator(qs, 25)
    page_obj = paginator.get_page(request.GET.get("page", 1))
    chain_state = AuditChainState.objects.filter(pk=1).first()
    return render(
        request,
        "dashboard/audit_trail.html",
        {
            "page_obj": page_obj,
            "actions": AuditAction.choices,
            "outcomes": AuditOutcome.choices,
            "action_filter": action_filter,
            "outcome_filter": outcome_filter,
            "chain_state": chain_state,
        },
    )


@require_GET
@auth_required
def profile_settings_page(request: HttpRequest) -> HttpResponse:
    return render(request, "dashboard/profile.html", {"profile_user": request.user})


@require_GET
@admin_audit_required
def admin_audit_dashboard_page(request: HttpRequest) -> HttpResponse:
    record_audit_event(
        actor=request.user,
        action=AuditAction.AUDIT_VIEW,
        outcome=AuditOutcome.SUCCESS,
        request_id=getattr(request, "request_id", ""),
        detail="Administrator opened restricted audit dashboard",
    )
    qs = AuditLog.objects.order_by("-sequence_number")
    action_filter = (request.GET.get("action") or "").strip().upper()
    outcome_filter = (request.GET.get("outcome") or "").strip().upper()
    if action_filter:
        qs = qs.filter(action=action_filter)
    if outcome_filter:
        qs = qs.filter(outcome=outcome_filter)

    paginator = Paginator(qs, 30)
    page_obj = paginator.get_page(request.GET.get("page", 1))
    chain_state = AuditChainState.objects.filter(pk=1).first()
    total_events = AuditLog.objects.count()
    denied_events = AuditLog.objects.filter(outcome=AuditOutcome.DENIED).count()
    failed_events = AuditLog.objects.filter(outcome=AuditOutcome.FAILURE).count()

    return render(
        request,
        "admin_audit/dashboard.html",
        {
            "page_obj": page_obj,
            "chain_state": chain_state,
            "actions": AuditAction.choices,
            "outcomes": AuditOutcome.choices,
            "action_filter": action_filter,
            "outcome_filter": outcome_filter,
            "summary": {
                "total_events": total_events,
                "denied_events": denied_events,
                "failed_events": failed_events,
            },
        },
    )


@require_GET
@admin_audit_required
def admin_audit_verify_page(request: HttpRequest) -> HttpResponse:
    report = verify_audit_integrity(update_state=True)
    record_audit_event(
        actor=request.user,
        action=AuditAction.AUDIT_VIEW,
        outcome=AuditOutcome.SUCCESS,
        request_id=getattr(request, "request_id", ""),
        detail=f"Administrator executed audit integrity verification: {report['status']}",
    )
    return render(request, "admin_audit/verify.html", {"report": report})


@require_GET
@admin_audit_required
def admin_security_events_page(request: HttpRequest) -> HttpResponse:
    record_audit_event(
        actor=request.user,
        action=AuditAction.AUDIT_VIEW,
        outcome=AuditOutcome.SUCCESS,
        request_id=getattr(request, "request_id", ""),
        detail="Administrator inspected denied/failed security events",
    )
    qs = AuditLog.objects.filter(
        outcome__in=[AuditOutcome.DENIED, AuditOutcome.FAILURE]
    ).order_by("-sequence_number")
    paginator = Paginator(qs, 30)
    page_obj = paginator.get_page(request.GET.get("page", 1))
    return render(request, "admin_audit/security_events.html", {"page_obj": page_obj})
