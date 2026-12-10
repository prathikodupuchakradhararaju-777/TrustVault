"""Document API URL routes."""
from django.urls import path
from apps.documents import views

urlpatterns = [
    path("documents/", views.list_documents_api, name="api_documents_list"),
    path("documents/upload/", views.upload_document_api, name="api_documents_upload"),
    path("documents/owned/", views.list_owned_documents_api, name="api_documents_owned"),
    path("documents/shared/", views.list_shared_documents_api, name="api_documents_shared"),
    path("documents/<uuid:doc_id>/", views.document_detail_api, name="api_document_detail"),
    path("documents/<uuid:doc_id>/preview/", views.document_preview_manifest_api, name="api_document_preview"),
    path("documents/<uuid:doc_id>/preview/<int:page>/", views.document_preview_page_api, name="api_document_preview_page"),
    path("documents/<uuid:doc_id>/download/", views.document_download_api, name="api_document_download"),
]
