"""Root and dashboard HTML page URL routes."""
from django.urls import path
from apps.dashboard import views

urlpatterns = [
    path("", views.landing_page, name="landing"),
    path("dashboard/", views.overview_dashboard, name="dashboard_overview"),
    path("dashboard/documents/", views.my_documents_page, name="my_documents"),
    path("dashboard/shared/", views.shared_with_me_page, name="shared_with_me"),
    path("dashboard/upload/", views.upload_document_page, name="upload_document"),
    path("dashboard/audit/", views.audit_trail_page, name="audit_trail"),
    path("dashboard/profile/", views.profile_settings_page, name="profile_settings"),
    path("documents/<uuid:doc_id>/", views.document_details_page, name="document_details"),
    path("documents/<uuid:doc_id>/viewer/", views.document_viewer_page, name="document_viewer"),
    path("documents/<uuid:doc_id>/sharing/", views.document_sharing_page, name="document_sharing"),
    path("admin-audit/", views.admin_audit_dashboard_page, name="admin_audit_dashboard"),
    path("admin-audit/verify/", views.admin_audit_verify_page, name="admin_audit_verify"),
    path("admin-audit/events/", views.admin_security_events_page, name="admin_security_events"),
]
