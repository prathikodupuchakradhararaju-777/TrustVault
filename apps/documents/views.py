"""Document API endpoints for upload, listing, metadata, preview, download, and deletion."""
from django.core.paginator import Paginator
from django.db import transaction
from django.db.models import Q
from django.http import HttpRequest, HttpResponse
from django.utils import timezone
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from apps.audit.models import AuditAction, AuditOutcome
from apps.audit.services import record_audit_event
from apps.common.decorators import auth_required
from apps.common.http import api_error, api_ok
from apps.documents.models import Document
from apps.documents.preview import PreviewRenderError
from apps.documents.validation import FileValidationError, validate_uploaded_file
from apps.permissions.models import DocumentPermission
from apps.permissions.services import (
    DocumentAction,
    authorize_and_fetch_download,
    authorize_and_render_preview_page,
    authorize_document_action,
)


def _serialize_document(doc: Document, *, permission_level: str, is_owner: bool) -> dict:
    return {
        "id": str(doc.id),
        "title": doc.title,
        "description": doc.description,
        "original_filename": doc.original_filename,
        "file_extension": doc.file_extension,
        "mime_type": doc.mime_type,
        "file_size": doc.file_size,
        "file_sha256": doc.file_sha256,
        "page_count": doc.page_count,
        "owner_username": doc.owner.username,
        "owner_email": doc.owner.email,
        "is_owner": is_owner,
        "permission_level": permission_level,
        "can_download": is_owner or permission_level == DocumentPermission.PermissionLevel.DOWNLOAD,
        "can_manage": is_owner,
        "created_at": doc.created_at.isoformat(),
        "updated_at": doc.updated_at.isoformat(),
    }


def _apply_list_filters(request: HttpRequest, docs_list: list[dict]) -> dict:
    q = (request.GET.get("q") or "").strip().lower()
    ext_filter = (request.GET.get("type") or "").strip().lower()
    perm_filter = (request.GET.get("permission") or "").strip().upper()
    sort_key = (request.GET.get("sort") or "-date").strip().lower()

    filtered = docs_list
    if q:
        filtered = [
            d
            for d in filtered
            if q in d["title"].lower()
            or q in d["description"].lower()
            or q in d["original_filename"].lower()
        ]
    if ext_filter and ext_filter != "all":
        filtered = [d for d in filtered if d["file_extension"] == ext_filter]
    if perm_filter and perm_filter != "ALL":
        filtered = [d for d in filtered if d["permission_level"] == perm_filter]

    reverse = sort_key.startswith("-")
    base_sort = sort_key.lstrip("-")
    if base_sort == "name":
        filtered.sort(key=lambda d: d["title"].lower(), reverse=reverse)
    elif base_sort == "size":
        filtered.sort(key=lambda d: d["file_size"], reverse=reverse)
    else:
        filtered.sort(key=lambda d: d["created_at"], reverse=True if sort_key == "-date" else reverse)

    try:
        page_num = max(int(request.GET.get("page", 1)), 1)
    except ValueError:
        page_num = 1
    try:
        page_size = min(max(int(request.GET.get("page_size", 20)), 1), 100)
    except ValueError:
        page_size = 20

    paginator = Paginator(filtered, page_size)
    page_obj = paginator.get_page(page_num)
    return {
        "documents": list(page_obj.object_list),
        "total": paginator.count,
        "page": page_obj.number,
        "num_pages": paginator.num_pages,
    }


def _collect_user_documents(user, *, scope: str) -> list[dict]:
    items: list[dict] = []
    if scope in ("all", "owned"):
        owned = Document.objects.select_related("owner").filter(owner=user, is_deleted=False)
        for doc in owned:
            items.append(_serialize_document(doc, permission_level="OWNER", is_owner=True))

    if scope in ("all", "shared"):
        perms = (
            DocumentPermission.objects.select_related("document", "document__owner")
            .filter(recipient=user, is_revoked=False, document__is_deleted=False)
        )
        for perm in perms:
            items.append(
                _serialize_document(
                    perm.document,
                    permission_level=perm.permission_level,
                    is_owner=False,
                )
            )
    return items


@require_GET
@auth_required
def list_documents_api(request: HttpRequest) -> HttpResponse:
    items = _collect_user_documents(request.user, scope="all")
    return api_ok(_apply_list_filters(request, items))


@require_GET
@auth_required
def list_owned_documents_api(request: HttpRequest) -> HttpResponse:
    items = _collect_user_documents(request.user, scope="owned")
    return api_ok(_apply_list_filters(request, items))


@require_GET
@auth_required
def list_shared_documents_api(request: HttpRequest) -> HttpResponse:
    items = _collect_user_documents(request.user, scope="shared")
    return api_ok(_apply_list_filters(request, items))


@require_POST
@auth_required
def upload_document_api(request: HttpRequest) -> HttpResponse:
    req_id = getattr(request, "request_id", "")
    title = (request.POST.get("title") or "").strip()
    description = (request.POST.get("description") or "").strip()
    uploaded = request.FILES.get("file")

    if not title or len(title) > 200:
        record_audit_event(
            actor=request.user,
            action=AuditAction.UPLOAD,
            outcome=AuditOutcome.FAILURE,
            request_id=req_id,
            detail="Upload rejected: missing or invalid title",
        )
        return api_error("Document title is required (1-200 characters).", status=400)

    if len(description) > 2000:
        return api_error("Description cannot exceed 2000 characters.", status=400)

    try:
        validated = validate_uploaded_file(uploaded)
    except FileValidationError as exc:
        record_audit_event(
            actor=request.user,
            action=AuditAction.UPLOAD,
            outcome=AuditOutcome.FAILURE,
            request_id=req_id,
            detail=f"Upload rejected: {exc.message}"[:255],
        )
        return api_error(exc.message, status=exc.status_code)

    with transaction.atomic():
        doc = Document.objects.create(
            owner=request.user,
            title=title,
            description=description,
            original_filename=validated.sanitized_filename,
            file_extension=validated.extension,
            mime_type=validated.mime_type,
            file_size=validated.file_size,
            file_content=validated.file_bytes,
            file_sha256=validated.sha256,
            page_count=validated.page_count,
        )
        record_audit_event(
            actor=request.user,
            action=AuditAction.UPLOAD,
            outcome=AuditOutcome.SUCCESS,
            document_id=doc.id,
            request_id=req_id,
            detail=f"Uploaded {doc.original_filename} ({doc.file_size} bytes)",
        )

    return api_ok(
        {
            "message": "Document uploaded securely.",
            "document": _serialize_document(doc, permission_level="OWNER", is_owner=True),
        },
        status=201,
    )


@require_http_methods(["GET", "HEAD", "DELETE"])
@auth_required
def document_detail_api(request: HttpRequest, doc_id) -> HttpResponse:
    req_id = getattr(request, "request_id", "")
    if request.method in ("GET", "HEAD"):
        auth_res = authorize_document_action(
            user=request.user,
            document_id=doc_id,
            required_action=DocumentAction.VIEW,
            request_id=req_id,
            audit_action_on_deny=AuditAction.VIEW,
            log_success=False,
        )
        if not auth_res.allowed or auth_res.document is None:
            return api_error(
                auth_res.reason,
                status=auth_res.status_code,
                code="forbidden" if auth_res.status_code == 403 else "not_found",
            )
        if request.method == "HEAD":
            return HttpResponse(status=200)
        return api_ok(
            {
                "document": _serialize_document(
                    auth_res.document,
                    permission_level=auth_res.permission_level or "VIEW",
                    is_owner=auth_res.is_owner,
                )
            }
        )

    # DELETE — owner-only atomic soft-deletion + byte wiping + audit preservation
    with transaction.atomic():
        auth_res = authorize_document_action(
            user=request.user,
            document_id=doc_id,
            required_action=DocumentAction.MANAGE,
            request_id=req_id,
            audit_action_on_deny=AuditAction.DELETE,
            log_success=False,
        )
        if not auth_res.allowed or auth_res.document is None:
            return api_error(
                auth_res.reason,
                status=auth_res.status_code,
                code="forbidden" if auth_res.status_code == 403 else "not_found",
            )

        doc = auth_res.document
        now = timezone.now()
        doc.is_deleted = True
        doc.deleted_at = now
        doc.file_content = b""
        doc.save(update_fields=["is_deleted", "deleted_at", "file_content", "updated_at"])

        DocumentPermission.objects.filter(document=doc, is_revoked=False).update(
            is_revoked=True,
            revoked_at=now,
            updated_at=now,
        )

        record_audit_event(
            actor=request.user,
            action=AuditAction.DELETE,
            outcome=AuditOutcome.SUCCESS,
            document_id=doc.id,
            request_id=req_id,
            detail=f"Owner deleted document {doc.original_filename}",
        )

    return api_ok({"message": "Document deleted permanently and active shares revoked."})


@require_http_methods(["GET", "HEAD"])
@auth_required
def document_preview_manifest_api(request: HttpRequest, doc_id) -> HttpResponse:
    """Open logical preview session: check VIEW authz, log single VIEW audit, return safe page URLs."""
    req_id = getattr(request, "request_id", "")
    is_head = request.method == "HEAD"
    auth_res = authorize_document_action(
        user=request.user,
        document_id=doc_id,
        required_action=DocumentAction.VIEW,
        request_id=req_id,
        audit_action_on_deny=AuditAction.VIEW,
        log_success=not is_head,
        success_audit_action=AuditAction.VIEW,
        success_detail="Opened document preview",
    )
    if not auth_res.allowed or auth_res.document is None:
        return api_error(
            auth_res.reason,
            status=auth_res.status_code,
            code="forbidden" if auth_res.status_code == 403 else "not_found",
        )
    if is_head:
        return HttpResponse(status=200)

    doc = auth_res.document
    pages = [f"/api/documents/{doc.id}/preview/{p}/" for p in range(1, doc.page_count + 1)]
    return api_ok(
        {
            "document_id": str(doc.id),
            "title": doc.title,
            "file_extension": doc.file_extension,
            "page_count": doc.page_count,
            "permission_level": auth_res.permission_level,
            "can_download": auth_res.is_owner or auth_res.permission_level == DocumentPermission.PermissionLevel.DOWNLOAD,
            "pages": pages,
        }
    )


@require_http_methods(["GET", "HEAD"])
@auth_required
def document_preview_page_api(request: HttpRequest, doc_id, page: int) -> HttpResponse:
    """Recheck DB authorization and serve a single rasterized/escaped preview page."""
    req_id = getattr(request, "request_id", "")
    if page < 1:
        return api_error("Invalid preview page number.", status=400)

    try:
        auth_res, rendered_bytes, content_type = authorize_and_render_preview_page(
            user=request.user,
            document_id=doc_id,
            page=page,
            request_id=req_id,
        )
    except PreviewRenderError as exc:
        return api_error(str(exc), status=400)

    if not auth_res.allowed or rendered_bytes is None:
        return api_error(
            auth_res.reason,
            status=auth_res.status_code,
            code="forbidden" if auth_res.status_code == 403 else "not_found",
        )

    if request.method == "HEAD":
        resp = HttpResponse(status=200, content_type=content_type)
    else:
        resp = HttpResponse(rendered_bytes, status=200, content_type=content_type)
    resp["Cache-Control"] = "no-store, no-cache, must-revalidate, private, max-age=0"
    resp["Pragma"] = "no-cache"
    resp["Expires"] = "0"
    resp["X-Content-Type-Options"] = "nosniff"
    return resp


@require_http_methods(["GET", "HEAD"])
@auth_required
def document_download_api(request: HttpRequest, doc_id) -> HttpResponse:
    """Strictly enforce DOWNLOAD/OWNER permission, verify SHA-256, log audit, and return original file."""
    req_id = getattr(request, "request_id", "")
    if request.method == "HEAD":
        auth_res = authorize_document_action(
            user=request.user,
            document_id=doc_id,
            required_action=DocumentAction.DOWNLOAD,
            request_id=req_id,
            audit_action_on_deny=AuditAction.DOWNLOAD,
            log_success=False,
        )
        if not auth_res.allowed or auth_res.document is None:
            return api_error(
                auth_res.reason,
                status=auth_res.status_code,
                code="forbidden" if auth_res.status_code == 403 else "not_found",
            )
        resp = HttpResponse(status=200, content_type=auth_res.document.mime_type)
        resp["Content-Length"] = str(auth_res.document.file_size)
        return resp

    try:
        auth_res, raw_bytes = authorize_and_fetch_download(
            user=request.user,
            document_id=doc_id,
            request_id=req_id,
        )
    except PreviewRenderError as exc:
        return api_error(str(exc), status=500)

    if not auth_res.allowed or auth_res.document is None or raw_bytes is None:
        return api_error(
            auth_res.reason,
            status=auth_res.status_code,
            code="forbidden" if auth_res.status_code == 403 else "not_found",
        )

    doc = auth_res.document
    safe_name = doc.original_filename.replace('"', "").replace("\r", "").replace("\n", "")
    resp = HttpResponse(raw_bytes, status=200, content_type=doc.mime_type)
    resp["Content-Disposition"] = f'attachment; filename="{safe_name}"'
    resp["Content-Length"] = str(len(raw_bytes))
    resp["X-Content-Type-Options"] = "nosniff"
    resp["Cache-Control"] = "no-store, no-cache, must-revalidate, private, max-age=0"
    resp["Pragma"] = "no-cache"
    resp["Expires"] = "0"
    return resp
