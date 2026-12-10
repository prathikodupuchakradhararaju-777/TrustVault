"""Multi-threaded PostgreSQL concurrency tests for G2 revocation and G5 audit chain integrity."""
from concurrent.futures import ThreadPoolExecutor
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import connections
import pytest

from apps.audit.models import AuditAction, AuditOutcome
from apps.audit.services import record_audit_event, verify_audit_integrity
from apps.permissions.services import revoke_permission


@pytest.mark.django_db(transaction=True)
def test_concurrent_audit_logging_preserves_hash_chain(actors):
    def _worker(i: int):
        connections.close_all()
        try:
            record_audit_event(
                actor=actors["user_a"],
                action=AuditAction.LOGIN,
                outcome=AuditOutcome.SUCCESS,
                detail=f"Concurrent audit #{i}",
            )
        finally:
            connections.close_all()

    with ThreadPoolExecutor(max_workers=6) as pool:
        futures = [pool.submit(_worker, i) for i in range(12)]
        for f in futures:
            f.result()

    report = verify_audit_integrity()
    assert report["valid"] is True
    assert report["checked_entries"] == 12


@pytest.mark.django_db(transaction=True)
def test_concurrent_access_and_revocation_serialization(actors, make_client):
    client_a = make_client(actors["user_a"])
    up = SimpleUploadedFile("concurrent.txt", b"sensitive payload", content_type="text/plain")
    resp = client_a.post("/api/documents/upload/", {"title": "Concurrent Doc", "file": up})
    assert resp.status_code == 201
    doc_id = resp.json()["document"]["id"]

    assert client_a.post(
        f"/api/documents/{doc_id}/share/",
        data={"email": actors["user_c"].email, "permission_level": "DOWNLOAD"},
        content_type="application/json",
    ).status_code == 201

    def _download_worker(_idx: int) -> int:
        connections.close_all()
        try:
            c = make_client(actors["user_c"])
            r = c.get(f"/api/documents/{doc_id}/download/")
            return r.status_code
        finally:
            connections.close_all()

    def _revoke_worker():
        connections.close_all()
        try:
            return revoke_permission(
                actor=actors["user_a"],
                document_id=doc_id,
                target_user_id=actors["user_c"].id,
                request_id="concurrent-revoke",
            )
        finally:
            connections.close_all()

    with ThreadPoolExecutor(max_workers=5) as pool:
        dl_futures = [pool.submit(_download_worker, i) for i in range(4)]
        rev_future = pool.submit(_revoke_worker)
        rev_res = rev_future.result()
        statuses = [f.result() for f in dl_futures]

    assert rev_res.ok is True
    # Every concurrent download either succeeded cleanly BEFORE revoke committed (200)
    # or was immediately rejected AFTER revoke committed (404) — never 500 or partial leak.
    assert all(s in (200, 404) for s in statuses)

    # After revocation has committed, 100% of subsequent downloads MUST be denied
    client_c_after = make_client(actors["user_c"])
    for _ in range(5):
        assert client_c_after.get(f"/api/documents/{doc_id}/download/").status_code == 404
        assert client_c_after.get(f"/api/documents/{doc_id}/preview/").status_code == 404
        assert client_c_after.get(f"/api/documents/{doc_id}/preview/1/").status_code == 404
