"""API views for document permissions, sharing, and immediate revocation."""
from django.http import HttpRequest, HttpResponse
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from apps.audit.models import AuditAction
from apps.common.decorators import auth_required
from apps.common.http import api_error, api_ok, parse_request_data
from apps.permissions.models import DocumentPermission
from apps.permissions.services import (
    DocumentAction,
    authorize_document_action,
    revoke_permission,
    share_document,
    update_permission_level,
)


def _serialize_permission(perm: DocumentPermission) -> dict:
    return {
        "permission_id": str(perm.id),
        "document_id": str(perm.document_id),
        "recipient_id": perm.recipient_id,
        "recipient_email": perm.recipient.email,
        "recipient_username": perm.recipient.username,
        "permission_level": perm.permission_level,
        "granted_at": perm.granted_at.isoformat(),
        "updated_at": perm.updated_at.isoformat(),
        "is_revoked": perm.is_revoked,
        "revoked_at": perm.revoked_at.isoformat() if perm.revoked_at else None,
    }


@require_GET
@auth_required
def list_permissions_api(request: HttpRequest, doc_id) -> HttpResponse:
    auth_res = authorize_document_action(
        user=request.user,
        document_id=doc_id,
        required_action=DocumentAction.MANAGE,
        request_id=getattr(request, "request_id", ""),
        audit_action_on_deny=AuditAction.SHARE,
        log_success=False,
    )
    if not auth_res.allowed:
        return api_error(
            auth_res.reason,
            status=auth_res.status_code,
            code="forbidden" if auth_res.status_code == 403 else "not_found",
        )

    perms = (
        DocumentPermission.objects.select_related("recipient")
        .filter(document=auth_res.document)
        .order_by("is_revoked", "-granted_at")
    )
    return api_ok({"permissions": [_serialize_permission(p) for p in perms]})


@require_POST
@auth_required
def share_document_api(request: HttpRequest, doc_id) -> HttpResponse:
    data = parse_request_data(request)
    recipient_email = (data.get("email") or data.get("recipient_email") or "").strip()
    permission_level = (data.get("permission_level") or data.get("permission") or "").strip()

    res = share_document(
        actor=request.user,
        document_id=doc_id,
        recipient_email=recipient_email,
        permission_level=permission_level,
        request_id=getattr(request, "request_id", ""),
    )
    if not res.ok:
        return api_error(res.message, status=res.status_code)
    return api_ok(
        {
            "message": res.message,
            "permission": _serialize_permission(res.permission),
        },
        status=res.status_code,
    )


@require_http_methods(["PATCH", "DELETE"])
@auth_required
def manage_user_permission_api(request: HttpRequest, doc_id, user_id: int) -> HttpResponse:
    req_id = getattr(request, "request_id", "")
    if request.method == "PATCH":
        data = parse_request_data(request)
        new_level = (data.get("permission_level") or data.get("permission") or "").strip()
        res = update_permission_level(
            actor=request.user,
            document_id=doc_id,
            target_user_id=user_id,
            new_permission_level=new_level,
            request_id=req_id,
        )
    else:
        res = revoke_permission(
            actor=request.user,
            document_id=doc_id,
            target_user_id=user_id,
            request_id=req_id,
        )

    if not res.ok:
        return api_error(res.message, status=res.status_code)
    return api_ok(
        {
            "message": res.message,
            "permission": _serialize_permission(res.permission),
        },
        status=res.status_code,
    )
