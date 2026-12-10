"""Mandatory G1, G2, G3, and G4 authorization, revocation, permission, and ownership tests."""
import uuid
from django.core.files.uploadedfile import SimpleUploadedFile
import pytest

from apps.documents.models import Document
from tests.conftest import build_valid_pdf_bytes


def _upload_sample_pdf(client, title="Confidential Report.pdf") -> tuple[str, bytes]:
    raw_pdf = build_valid_pdf_bytes("Top Secret Financial Results", pages=2)
    up = SimpleUploadedFile("report.pdf", raw_pdf, content_type="application/pdf")
    resp = client.post("/api/documents/upload/", {"title": title, "file": up})
    assert resp.status_code == 201
    return resp.json()["document"]["id"], raw_pdf


@pytest.mark.django_db
def test_g1_no_unauthorized_access_and_idor_prevention(actors, make_client):
    client_a = make_client(actors["user_a"])
    client_d = make_client(actors["user_d"])
    anon = make_client(None)
    doc_id, _ = _upload_sample_pdf(client_a, title="UniqueProjectFalcon")

    # Anonymous access rejected
    assert anon.get(f"/api/documents/{doc_id}/").status_code == 401
    assert anon.get(f"/api/documents/{doc_id}/preview/").status_code == 401
    assert anon.get(f"/api/documents/{doc_id}/preview/1/").status_code == 401
    assert anon.get(f"/api/documents/{doc_id}/download/").status_code == 401

    # Unauthorized ordinary user (User D) rejected on every endpoint
    assert client_d.get(f"/api/documents/{doc_id}/").status_code == 404
    assert client_d.get(f"/api/documents/{doc_id}/preview/").status_code == 404
    assert client_d.get(f"/api/documents/{doc_id}/preview/1/").status_code == 404
    assert client_d.get(f"/api/documents/{doc_id}/download/").status_code == 404
    assert client_d.get(f"/api/documents/{doc_id}/audit/").status_code == 404
    assert client_d.get(f"/documents/{doc_id}/viewer/").status_code == 404

    # Guessing random UUID returns identical 404
    random_id = uuid.uuid4()
    assert client_d.get(f"/api/documents/{random_id}/").status_code == 404

    # Unauthorized HEAD and Range requests rejected without leaking document size or disposition
    head_resp = client_d.head(f"/api/documents/{doc_id}/download/")
    assert head_resp.status_code == 404
    assert "Content-Disposition" not in head_resp
    assert int(head_resp.get("Content-Length", 0)) < 200
    range_resp = client_d.get(f"/api/documents/{doc_id}/download/", HTTP_RANGE="bytes=0-100")
    assert range_resp.status_code == 404

    # Search does not leak another user's private document
    search_resp = client_d.get("/api/documents/?q=UniqueProjectFalcon")
    assert search_resp.status_code == 200
    assert search_resp.json()["documents"] == []

    # Direct storage routes do not exist
    assert client_d.get("/media/report.pdf").status_code == 404
    assert client_d.get("/uploads/report.pdf").status_code == 404

    # Audit API for User D does not reveal User A's upload or any other user's events on doc_id
    audit_resp = client_d.get("/api/audit/")
    assert audit_resp.status_code == 200
    events = audit_resp.json()["events"]
    assert all(ev["actor_id"] == actors["user_d"].id for ev in events)
    assert all(not (ev["document_id"] == doc_id and ev["outcome"] == "SUCCESS") for ev in events)


@pytest.mark.django_db
def test_g2_immediate_revocation_and_cache_headers(actors, make_client):
    client_a = make_client(actors["user_a"])
    client_e_1 = make_client(actors["user_e"])
    client_e_2 = make_client(actors["user_e"])
    doc_id, _ = _upload_sample_pdf(client_a, title="M&A Agreement")

    # Grant DOWNLOAD to User E
    share_resp = client_a.post(
        f"/api/documents/{doc_id}/share/",
        data={"email": actors["user_e"].email, "permission_level": "DOWNLOAD"},
        content_type="application/json",
    )
    assert share_resp.status_code == 201

    preview_url = f"/api/documents/{doc_id}/preview/"
    page_url = f"/api/documents/{doc_id}/preview/1/"
    download_url = f"/api/documents/{doc_id}/download/"
    meta_url = f"/api/documents/{doc_id}/"

    # Verify access works and responses have no-store caching directives
    dl_ok = client_e_1.get(download_url)
    assert dl_ok.status_code == 200
    assert "no-store" in dl_ok["Cache-Control"]
    assert "private" in dl_ok["Cache-Control"]
    assert client_e_2.get(page_url).status_code == 200
    assert len(client_e_1.get("/api/documents/shared/").json()["documents"]) == 1

    # Owner revokes User E immediately
    rev = client_a.delete(f"/api/documents/{doc_id}/permissions/{actors['user_e'].id}/")
    assert rev.status_code == 200

    # Both existing sessions immediately rejected across all URLs
    for sess in (client_e_1, client_e_2):
        assert sess.get(preview_url).status_code == 404
        assert sess.get(page_url).status_code == 404
        assert sess.get(download_url).status_code == 404
        assert sess.get(meta_url).status_code == 404

    # Disappears from Shared With Me
    assert client_e_1.get("/api/documents/shared/").json()["documents"] == []
    assert "M&A Agreement" not in client_e_1.get("/dashboard/shared/").content.decode("utf-8")


@pytest.mark.django_db
def test_g2_downgrade_download_to_view_takes_effect_immediately(actors, make_client):
    client_a = make_client(actors["user_a"])
    client_c = make_client(actors["user_c"])
    doc_id, _ = _upload_sample_pdf(client_a)

    assert client_a.post(
        f"/api/documents/{doc_id}/share/",
        data={"email": actors["user_c"].email, "permission_level": "DOWNLOAD"},
        content_type="application/json",
    ).status_code == 201
    assert client_c.get(f"/api/documents/{doc_id}/download/").status_code == 200

    # Downgrade to VIEW
    patch_resp = client_a.patch(
        f"/api/documents/{doc_id}/permissions/{actors['user_c'].id}/",
        data={"permission_level": "VIEW"},
        content_type="application/json",
    )
    assert patch_resp.status_code == 200
    assert client_c.get(f"/api/documents/{doc_id}/download/").status_code == 403
    assert client_c.get(f"/api/documents/{doc_id}/preview/1/").status_code == 200


@pytest.mark.django_db
def test_g3_permission_levels_and_safe_preview_bytes(actors, make_client):
    client_a = make_client(actors["user_a"])
    client_b = make_client(actors["user_b"])
    client_c = make_client(actors["user_c"])
    doc_id, raw_pdf = _upload_sample_pdf(client_a)

    assert client_a.post(
        f"/api/documents/{doc_id}/share/",
        data={"email": actors["user_b"].email, "permission_level": "VIEW"},
        content_type="application/json",
    ).status_code == 201
    assert client_a.post(
        f"/api/documents/{doc_id}/share/",
        data={"email": actors["user_c"].email, "permission_level": "DOWNLOAD"},
        content_type="application/json",
    ).status_code == 201

    # View-only user B can preview, receives PNG rasterized image, NEVER raw PDF bytes
    manifest = client_b.get(f"/api/documents/{doc_id}/preview/")
    assert manifest.status_code == 200
    assert manifest.json()["can_download"] is False

    page1 = client_b.get(f"/api/documents/{doc_id}/preview/1/")
    assert page1.status_code == 200
    assert page1["Content-Type"] == "image/png"
    assert page1.content.startswith(b"\x89PNG\r\n\x1a\n")
    assert b"%PDF-" not in page1.content

    # View-only user B cannot download, upgrade own permission, share, revoke, or delete
    assert client_b.get(f"/api/documents/{doc_id}/download/").status_code == 403
    assert client_b.patch(
        f"/api/documents/{doc_id}/permissions/{actors['user_b'].id}/",
        data={"permission_level": "DOWNLOAD"},
        content_type="application/json",
    ).status_code == 403
    assert client_b.post(
        f"/api/documents/{doc_id}/share/",
        data={"email": actors["user_d"].email, "permission_level": "VIEW"},
        content_type="application/json",
    ).status_code == 403
    assert client_b.delete(f"/api/documents/{doc_id}/permissions/{actors['user_c'].id}/").status_code == 403
    assert client_b.delete(f"/api/documents/{doc_id}/").status_code == 403

    # Download user C can download exact original PDF, but cannot share, revoke, or delete
    dl_c = client_c.get(f"/api/documents/{doc_id}/download/")
    assert dl_c.status_code == 200
    assert dl_c.content == raw_pdf
    assert client_c.post(
        f"/api/documents/{doc_id}/share/",
        data={"email": actors["user_d"].email, "permission_level": "VIEW"},
        content_type="application/json",
    ).status_code == 403
    assert client_c.delete(f"/api/documents/{doc_id}/permissions/{actors['user_b'].id}/").status_code == 403
    assert client_c.delete(f"/api/documents/{doc_id}/").status_code == 403


@pytest.mark.django_db
def test_g4_ownership_and_admin_content_isolation(actors, make_client):
    client_a = make_client(actors["user_a"])
    client_d = make_client(actors["user_d"])
    client_admin = make_client(actors["admin"])

    # Supplying spoofed owner_id during upload never assigns ownership to someone else
    up = SimpleUploadedFile("spoof.txt", b"owned by A", content_type="text/plain")
    resp = client_a.post(
        "/api/documents/upload/",
        {"title": "Spoof Test", "owner_id": str(actors["user_d"].id), "file": up},
    )
    assert resp.status_code == 201
    doc_id = resp.json()["document"]["id"]
    assert Document.objects.get(id=doc_id).owner_id == actors["user_a"].id

    # Admin CANNOT read, preview, download, share, or delete confidential document content
    assert client_admin.get(f"/api/documents/{doc_id}/").status_code == 404
    assert client_admin.get(f"/api/documents/{doc_id}/preview/").status_code == 404
    assert client_admin.get(f"/api/documents/{doc_id}/preview/1/").status_code == 404
    assert client_admin.get(f"/api/documents/{doc_id}/download/").status_code == 404
    assert client_admin.post(
        f"/api/documents/{doc_id}/share/",
        data={"email": actors["admin"].email, "permission_level": "DOWNLOAD"},
        content_type="application/json",
    ).status_code == 404
    assert client_admin.delete(f"/api/documents/{doc_id}/").status_code == 404

    # Ordinary user cannot access admin audit interface
    assert client_d.get("/admin-audit/").status_code == 403
    assert client_d.get("/api/admin/audit/").status_code == 403
    assert client_d.get("/api/admin/audit/verify/").status_code == 403

    # Admin CAN access admin audit interface and integrity verification
    assert client_admin.get("/api/admin/audit/").status_code == 200
    assert client_admin.get("/api/admin/audit/verify/").status_code == 200
