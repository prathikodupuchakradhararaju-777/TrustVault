"""File validation, storage integrity, checksum, and deletion security tests."""
import hashlib
from django.core.files.uploadedfile import SimpleUploadedFile
import pytest

from apps.documents.models import Document
from tests.conftest import build_valid_jpeg_bytes, build_valid_pdf_bytes, build_valid_png_bytes


@pytest.mark.django_db
def test_valid_uploads_and_checksum_verification(actors, make_client):
    client = make_client(actors["user_a"])
    pdf_bytes = build_valid_pdf_bytes("Board Briefing", pages=2)
    png_bytes = build_valid_png_bytes()
    jpg_bytes = build_valid_jpeg_bytes()
    txt_bytes = b"Confidential project notes\nLine 2"

    cases = [
        ("briefing.pdf", pdf_bytes, "application/pdf"),
        ("diagram.png", png_bytes, "image/png"),
        ("photo.jpg", jpg_bytes, "image/jpeg"),
        ("notes.txt", txt_bytes, "text/plain"),
    ]
    for fname, raw, mime in cases:
        up = SimpleUploadedFile(fname, raw, content_type=mime)
        resp = client.post("/api/documents/upload/", {"title": fname, "file": up})
        assert resp.status_code == 201, resp.content
        doc_id = resp.json()["document"]["id"]

        dl = client.get(f"/api/documents/{doc_id}/download/")
        assert dl.status_code == 200
        assert dl.content == raw
        assert hashlib.sha256(dl.content).hexdigest() == hashlib.sha256(raw).hexdigest()


@pytest.mark.django_db
def test_reject_unsupported_and_malicious_extensions(actors, make_client):
    client = make_client(actors["user_a"])
    for fname, body, mime in [
        ("evil.html", b"<script>alert(1)</script>", "text/html"),
        ("vector.svg", b"<svg onload=alert(1)></svg>", "image/svg+xml"),
        ("payload.exe", b"MZ\x90\x00", "application/octet-stream"),
        ("script.sh", b"#!/bin/sh\nrm -rf /", "text/x-sh"),
    ]:
        up = SimpleUploadedFile(fname, body, content_type=mime)
        resp = client.post("/api/documents/upload/", {"title": fname, "file": up})
        assert resp.status_code == 400


@pytest.mark.django_db
def test_reject_oversized_and_empty_files(actors, make_client, settings):
    settings.MAX_UPLOAD_BYTES = 1024
    client = make_client(actors["user_a"])

    empty = SimpleUploadedFile("empty.txt", b"", content_type="text/plain")
    assert client.post("/api/documents/upload/", {"title": "Empty", "file": empty}).status_code == 400

    oversized = SimpleUploadedFile("big.txt", b"A" * 2048, content_type="text/plain")
    assert client.post("/api/documents/upload/", {"title": "Big", "file": oversized}).status_code == 413


@pytest.mark.django_db
def test_reject_mime_mismatch_renamed_malicious_and_malformed_files(actors, make_client):
    client = make_client(actors["user_a"])

    # HTML renamed to .pdf
    fake_pdf = SimpleUploadedFile("report.pdf", b"<html><script>alert(1)</script></html>", content_type="application/pdf")
    assert client.post("/api/documents/upload/", {"title": "Fake PDF", "file": fake_pdf}).status_code == 400

    # Text claimed as image/png
    wrong_mime = SimpleUploadedFile("note.txt", b"hello", content_type="text/html")
    assert client.post("/api/documents/upload/", {"title": "Wrong MIME", "file": wrong_mime}).status_code == 400

    # Malformed PDF header with corrupt body
    corrupt_pdf = SimpleUploadedFile("corrupt.pdf", b"%PDF-1.4\nnot-valid-xref-at-all", content_type="application/pdf")
    assert client.post("/api/documents/upload/", {"title": "Corrupt PDF", "file": corrupt_pdf}).status_code == 400

    # Malformed PNG
    corrupt_png = SimpleUploadedFile("bad.png", b"\x89PNG\r\n\x1a\ncorrupteddata", content_type="image/png")
    assert client.post("/api/documents/upload/", {"title": "Corrupt PNG", "file": corrupt_png}).status_code == 400


@pytest.mark.django_db
def test_reject_path_traversal_filenames(actors, make_client):
    from apps.documents.validation import FileValidationError, sanitize_and_validate_filename

    for bad_name in ["../../etc/passwd.txt", "..\\secret.txt", ".hidden.txt", "foo/../bar.txt"]:
        with pytest.raises(FileValidationError):
            sanitize_and_validate_filename(bad_name)

    client = make_client(actors["user_a"])
    for bad_name in [".hidden.txt", "..secret.txt"]:
        up = SimpleUploadedFile(bad_name, b"safe text", content_type="text/plain")
        up.name = bad_name
        resp = client.post("/api/documents/upload/", {"title": "Traversal", "file": up})
        assert resp.status_code == 400

    # Even if a multipart parser strips directory prefixes before the view, stored name has zero traversal
    up_path = SimpleUploadedFile("passwd.txt", b"safe text", content_type="text/plain")
    up_path.name = "../../etc/passwd.txt"
    resp_path = client.post("/api/documents/upload/", {"title": "Stripped Path", "file": up_path})
    assert resp_path.status_code in (201, 400)
    if resp_path.status_code == 201:
        stored_name = resp_path.json()["document"]["original_filename"]
        assert ".." not in stored_name and "/" not in stored_name and "\\" not in stored_name


@pytest.mark.django_db
def test_file_integrity_tamper_detection_and_access_after_deletion(actors, make_client):
    client_a = make_client(actors["user_a"])
    client_c = make_client(actors["user_c"])
    up = SimpleUploadedFile("secret.txt", b"original secret", content_type="text/plain")
    resp = client_a.post("/api/documents/upload/", {"title": "Integrity Doc", "file": up})
    assert resp.status_code == 201
    doc_id = resp.json()["document"]["id"]

    # Share with C
    assert client_a.post(
        f"/api/documents/{doc_id}/share/",
        data={"email": actors["user_c"].email, "permission_level": "DOWNLOAD"},
        content_type="application/json",
    ).status_code == 201

    # Corrupt stored bytes in DB directly without updating sha256
    Document.objects.filter(id=doc_id).update(file_content=b"tampered bytes")
    assert client_c.get(f"/api/documents/{doc_id}/download/").status_code == 500

    # Restore valid bytes and then delete via owner
    Document.objects.filter(id=doc_id).update(file_content=b"original secret")
    del_resp = client_a.delete(f"/api/documents/{doc_id}/")
    assert del_resp.status_code == 200

    # Stored bytes wiped and access denied for both owner and former recipient
    doc = Document.objects.get(id=doc_id)
    assert doc.is_deleted is True
    assert bytes(doc.file_content) == b""
    assert client_a.get(f"/api/documents/{doc_id}/").status_code == 404
    assert client_c.get(f"/api/documents/{doc_id}/download/").status_code == 404
