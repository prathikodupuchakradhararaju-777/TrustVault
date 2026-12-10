"""Decorators for enforcing authentication and role access consistently."""
from functools import wraps
from django.contrib.auth.views import redirect_to_login
from django.http import HttpRequest, HttpResponse

from apps.common.http import api_error, wants_json


def auth_required(view_func):
    """Require authenticated active user; return 401 JSON for APIs or redirect HTML pages."""

    @wraps(view_func)
    def _wrapped(request: HttpRequest, *args, **kwargs) -> HttpResponse:
        if not request.user.is_authenticated or not request.user.is_active:
            if wants_json(request):
                return api_error("Authentication required.", status=401, code="authentication_required")
            return redirect_to_login(request.get_full_path())
        return view_func(request, *args, **kwargs)

    return _wrapped


def admin_audit_required(view_func):
    """Restrict access strictly to authenticated ADMIN role users."""

    @wraps(view_func)
    def _wrapped(request: HttpRequest, *args, **kwargs) -> HttpResponse:
        if not request.user.is_authenticated or not request.user.is_active:
            if wants_json(request):
                return api_error("Authentication required.", status=401, code="authentication_required")
            return redirect_to_login(request.get_full_path())
        if not request.user.is_admin:
            from apps.audit.services import record_audit_event
            from apps.audit.models import AuditAction, AuditOutcome

            record_audit_event(
                actor=request.user,
                action=AuditAction.AUDIT_VIEW,
                outcome=AuditOutcome.DENIED,
                request_id=getattr(request, "request_id", ""),
                detail="Non-admin user attempted to access restricted admin audit interface",
            )
            if wants_json(request):
                return api_error("Administrator privileges are required.", status=403, code="forbidden")
            from django.shortcuts import render

            return render(request, "public/403.html", status=403)
        return view_func(request, *args, **kwargs)

    return _wrapped
