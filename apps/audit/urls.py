"""Audit API routes."""
from django.urls import path
from apps.audit import views

urlpatterns = [
    path("audit/", views.user_audit_api, name="api_user_audit"),
    path("documents/<uuid:doc_id>/audit/", views.document_audit_api, name="api_document_audit"),
    path("admin/audit/", views.admin_audit_api, name="api_admin_audit"),
    path("admin/audit/verify/", views.admin_audit_verify_api, name="api_admin_audit_verify"),
]
