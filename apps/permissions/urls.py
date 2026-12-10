"""Permission & sharing API routes."""
from django.urls import path
from apps.permissions import views

urlpatterns = [
    path("documents/<uuid:doc_id>/permissions/", views.list_permissions_api, name="api_doc_permissions"),
    path("documents/<uuid:doc_id>/share/", views.share_document_api, name="api_doc_share"),
    path(
        "documents/<uuid:doc_id>/permissions/<int:user_id>/",
        views.manage_user_permission_api,
        name="api_doc_permission_user",
    ),
]
