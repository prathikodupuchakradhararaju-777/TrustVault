"""Top-level URL routing for TrustVault."""
from django.urls import include, path
from apps.common import views as common_views

urlpatterns = [
    path("health/", common_views.health_check, name="health_check"),
    path("auth/", include("apps.accounts.urls")),
    path("api/", include("apps.documents.urls")),
    path("api/", include("apps.permissions.urls")),
    path("api/", include("apps.audit.urls")),
    path("", include("apps.dashboard.urls")),
]

handler403 = "apps.common.views.error_403"
handler404 = "apps.common.views.error_404"
handler500 = "apps.common.views.error_500"
