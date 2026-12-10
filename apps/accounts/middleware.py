"""Middleware verifying server-side session version on every authenticated request."""
from django.contrib.auth import logout
from django.http import HttpRequest, HttpResponse
from django.shortcuts import redirect

from apps.common.http import api_error, wants_json


class SessionValidityMiddleware:
    """Immediately invalidate sessions whose session_version predates a password change."""

    SESSION_VERSION_KEY = "tv_session_version"

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        if hasattr(request, "user") and request.user.is_authenticated:
            session_ver = request.session.get(self.SESSION_VERSION_KEY)
            if not request.user.is_active or session_ver != request.user.session_version:
                logout(request)
                if wants_json(request):
                    return api_error(
                        "Your session is no longer valid. Please log in again.",
                        status=401,
                        code="session_invalidated",
                    )
                return redirect("/auth/login/")
        return self.get_response(request)
