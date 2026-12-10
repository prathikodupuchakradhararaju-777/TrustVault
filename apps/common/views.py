"""Common views: health check and custom error pages."""
from django.db import connection
from django.http import HttpRequest, HttpResponse, JsonResponse
from django.shortcuts import render

from apps.common.http import api_error, wants_json


def health_check(request: HttpRequest) -> JsonResponse:
    """Verify PostgreSQL connectivity without disclosing infrastructure details."""
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")
            cursor.fetchone()
        return JsonResponse({"status": "ok", "database": "connected"}, status=200)
    except Exception:
        return JsonResponse({"status": "degraded", "database": "unavailable"}, status=503)


def error_403(request: HttpRequest, exception=None) -> HttpResponse:
    if wants_json(request):
        return api_error("You do not have permission to perform this action.", status=403, code="forbidden")
    return render(request, "public/403.html", status=403)


def error_404(request: HttpRequest, exception=None) -> HttpResponse:
    if wants_json(request):
        return api_error("The requested resource was not found.", status=404, code="not_found")
    return render(request, "public/404.html", status=404)


def error_500(request: HttpRequest) -> HttpResponse:
    if wants_json(request):
        return api_error("An unexpected internal error occurred.", status=500, code="internal_error")
    return render(request, "public/500.html", status=500)
