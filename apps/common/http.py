"""Shared HTTP and security utilities."""
import json
from typing import Any
from django.conf import settings
from django.http import HttpRequest, JsonResponse


def wants_json(request: HttpRequest) -> bool:
    """Determine if the caller expects a JSON API response."""
    if request.path.startswith("/api/") or request.path == "/auth/me/":
        return True
    if request.content_type and "application/json" in request.content_type:
        return True
    accept = request.headers.get("Accept", "")
    if "application/json" in accept and "text/html" not in accept:
        return True
    if request.headers.get("X-Requested-With") == "XMLHttpRequest":
        return True
    return False


def parse_request_data(request: HttpRequest) -> dict[str, Any]:
    """Safely parse JSON or form POST payload into a plain dict."""
    if request.content_type and "application/json" in request.content_type:
        if not request.body:
            return {}
        try:
            parsed = json.loads(request.body.decode("utf-8"))
            if isinstance(parsed, dict):
                return parsed
            return {}
        except (ValueError, UnicodeDecodeError):
            return {}
    return request.POST.dict()


def get_client_ip(request: HttpRequest) -> str:
    """Get client IP, trusting proxy headers only when explicitly configured."""
    if getattr(settings, "TRUSTED_PROXY_HEADERS", False):
        xff = request.META.get("HTTP_X_FORWARDED_FOR", "")
        if xff:
            return xff.split(",")[0].strip()[:64]
    return (request.META.get("REMOTE_ADDR") or "127.0.0.1")[:64]


def api_error(message: str, status: int, code: str | None = None, extra: dict[str, Any] | None = None) -> JsonResponse:
    payload: dict[str, Any] = {"ok": False, "error": message}
    if code:
        payload["code"] = code
    if extra:
        payload.update(extra)
    return JsonResponse(payload, status=status)


def api_ok(data: dict[str, Any] | None = None, status: int = 200) -> JsonResponse:
    payload: dict[str, Any] = {"ok": True}
    if data:
        payload.update(data)
    return JsonResponse(payload, status=status)
