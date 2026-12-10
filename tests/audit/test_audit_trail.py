"""Mandatory G5 tamper-evident audit trail, DB role privilege, trigger, and checkpoint tests."""
import json
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import connection
import psycopg
import pytest

from apps.audit.models import AuditAction, AuditChainState, AuditLog, AuditOutcome
from apps.audit.services import record_audit_event, verify_audit_integrity
from apps.documents.models import Document
from apps.permissions.models import DocumentPermission
from tests.conftest import build_valid_pdf_bytes, get_runtime_db_dsn_for_current_db


@pytest.mark.django_db(transaction=True)
def test_g5_exact_audit_counts_no_double_logging_and_survival(actors, make_client):
    client_a = make_client(actors["user_a"])
    client_c = make_client(actors["user_c"])
    client_admin = make_client(actors["admin"])

    # Login creates exactly 1 LOGIN SUCCESS per login
    assert AuditLog.objects.filter(
        actor_id_snapshot=actors["user_a"].id, action=AuditAction.LOGIN, outcome=AuditOutcome.SUCCESS
    ).count() == 1

    # Upload creates exactly 1 UPLOAD SUCCESS
    raw_pdf = build_valid_pdf_bytes("Audit Test PDF", pages=3)
    up = SimpleUploadedFile("audit_doc.pdf", raw_pdf, content_type="application/pdf")
    up_resp = client_a.post("/api/documents/upload/", {"title": "Audit Doc", "file": up})
    assert up_resp.status_code == 201
    doc_id = up_resp.json()["document"]["id"]
    assert AuditLog.objects.filter(document_id=doc_id, action=AuditAction.UPLOAD, outcome=AuditOutcome.SUCCESS).count() == 1

    # Share creates exactly 1 SHARE SUCCESS
    assert client_a.post(
        f"/api/documents/{doc_id}/share/",
        data={"email": actors["user_c"].email, "permission_level": "VIEW"},
        content_type="application/json",
    ).status_code == 201
    assert AuditLog.objects.filter(document_id=doc_id, action=AuditAction.SHARE, outcome=AuditOutcome.SUCCESS).count() == 1

    # Permission change logs previous and updated permission
    assert client_a.patch(
        f"/api/documents/{doc_id}/permissions/{actors['user_c'].id}/",
        data={"permission_level": "DOWNLOAD"},
        content_type="application/json",
    ).status_code == 200
    p_ev = AuditLog.objects.get(document_id=doc_id, action=AuditAction.PERMISSION_CHANGE, outcome=AuditOutcome.SUCCESS)
    assert p_ev.previous_permission == "VIEW"
    assert p_ev.updated_permission == "DOWNLOAD"

    # Logical preview open creates exactly 1 VIEW SUCCESS; subsequent page fetches don't multiply it
    assert client_c.get(f"/api/documents/{doc_id}/preview/").status_code == 200
    assert client_c.get(f"/api/documents/{doc_id}/preview/1/").status_code == 200
    assert client_c.get(f"/api/documents/{doc_id}/preview/2/").status_code == 200
    assert AuditLog.objects.filter(
        document_id=doc_id, actor_id_snapshot=actors["user_c"].id, action=AuditAction.VIEW, outcome=AuditOutcome.SUCCESS
    ).count() == 1

    # Download creates exactly 1 DOWNLOAD SUCCESS
    assert client_c.get(f"/api/documents/{doc_id}/download/").status_code == 200
    assert AuditLog.objects.filter(
        document_id=doc_id, actor_id_snapshot=actors["user_c"].id, action=AuditAction.DOWNLOAD, outcome=AuditOutcome.SUCCESS
    ).count() == 1

    # Revoke creates 1 REVOKE SUCCESS; repeated revoke returns 409 and does NOT duplicate REVOKE SUCCESS
    assert client_a.delete(f"/api/documents/{doc_id}/permissions/{actors['user_c'].id}/").status_code == 200
    assert client_a.delete(f"/api/documents/{doc_id}/permissions/{actors['user_c'].id}/").status_code == 409
    assert AuditLog.objects.filter(document_id=doc_id, action=AuditAction.REVOKE, outcome=AuditOutcome.SUCCESS).count() == 1

    # Delete creates 1 DELETE SUCCESS, and ALL prior audit entries survive document deletion
    assert client_a.delete(f"/api/documents/{doc_id}/").status_code == 200
    assert AuditLog.objects.filter(document_id=doc_id, action=AuditAction.DELETE, outcome=AuditOutcome.SUCCESS).count() == 1
    assert AuditLog.objects.filter(document_id=doc_id).count() >= 6

    # Integrity verification succeeds cleanly
    verify_resp = client_admin.get("/api/admin/audit/verify/")
    assert verify_resp.status_code == 200
    assert verify_resp.json()["verification"]["valid"] is True


@pytest.mark.django_db
def test_g5_audit_write_failure_prevents_protected_operations(actors, make_client, monkeypatch):
    client_a = make_client(actors["user_a"])
    client_c = make_client(actors["user_c"])
    up = SimpleUploadedFile("atomic.txt", b"atomic content", content_type="text/plain")
    resp = client_a.post("/api/documents/upload/", {"title": "Atomic Doc", "file": up})
    assert resp.status_code == 201
    doc_id = resp.json()["document"]["id"]

    # Simulate audit write failure during share -> permission MUST NOT be committed
    def _boom(**kwargs):
        raise RuntimeError("Simulated audit subsystem failure")

    monkeypatch.setattr("apps.permissions.services.record_audit_event", _boom)
    with pytest.raises(RuntimeError):
        client_a.post(
            f"/api/documents/{doc_id}/share/",
            data={"email": actors["user_c"].email, "permission_level": "DOWNLOAD"},
            content_type="application/json",
        )
    assert not DocumentPermission.objects.filter(document_id=doc_id, recipient=actors["user_c"]).exists()

    # Simulate audit failure during upload -> Document MUST NOT be persisted
    monkeypatch.setattr("apps.documents.views.record_audit_event", _boom)
    up2 = SimpleUploadedFile("should_rollback.txt", b"rollback", content_type="text/plain")
    with pytest.raises(RuntimeError):
        client_a.post("/api/documents/upload/", {"title": "Rollback Doc", "file": up2})
    assert not Document.objects.filter(title="Rollback Doc").exists()


@pytest.mark.django_db
def test_g5_api_audit_mutation_and_deletion_rejected(actors, make_client):
    client_a = make_client(actors["user_a"])
    client_admin = make_client(actors["admin"])
    for method in ("post", "put", "patch", "delete"):
        assert getattr(client_a, method)("/api/audit/").status_code == 405
        assert getattr(client_admin, method)("/api/admin/audit/").status_code == 405


@pytest.mark.django_db(transaction=True)
def test_g5_postgresql_runtime_role_and_trigger_protections(actors, make_client):
    make_client(actors["user_a"])
    entry = AuditLog.objects.order_by("sequence_number").first()
    assert entry is not None

    # 1. Runtime role (trustvault_app) lacks UPDATE, DELETE, TRUNCATE, and ALTER privileges
    runtime_dsn = get_runtime_db_dsn_for_current_db()
    with psycopg.connect(runtime_dsn, autocommit=True) as rconn:
        with rconn.cursor() as cur:
            for stmt in [
                f"UPDATE audit_auditlog SET detail = 'hacked' WHERE id = {entry.id}",
                f"DELETE FROM audit_auditlog WHERE id = {entry.id}",
                "TRUNCATE TABLE audit_auditlog",
                "ALTER TABLE audit_auditlog DISABLE TRIGGER ALL",
            ]:
                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    cur.execute(stmt)

    # 2. Even table owner (migrator) is blocked by database triggers during normal operation
    with connection.cursor() as cur:
        for stmt in [
            f"UPDATE audit_auditlog SET detail = 'hacked' WHERE id = {entry.id}",
            f"DELETE FROM audit_auditlog WHERE id = {entry.id}",
            "TRUNCATE TABLE audit_auditlog",
        ]:
            with pytest.raises(Exception):
                cur.execute(stmt)


@pytest.mark.django_db(transaction=True)
def test_g5_tamper_detection_edit_remove_reorder_and_tail_deletion(actors):
    # Create 4 chained entries
    for idx in range(1, 5):
        record_audit_event(
            actor=actors["user_a"],
            action=AuditAction.LOGIN,
            outcome=AuditOutcome.SUCCESS,
            detail=f"Event #{idx}",
        )
    assert verify_audit_integrity()["valid"] is True

    # Test 1: Historical field tamper (in isolated privileged test setup, temporarily bypass trigger)
    with connection.cursor() as cur:
        cur.execute("ALTER TABLE audit_auditlog DISABLE TRIGGER trg_audit_log_no_update")
        cur.execute("UPDATE audit_auditlog SET detail = 'tampered-detail' WHERE sequence_number = 2")
        cur.execute("ALTER TABLE audit_auditlog ENABLE TRIGGER trg_audit_log_no_update")

    res_edit = verify_audit_integrity()
    assert res_edit["valid"] is False
    assert any("HMAC tamper mismatch" in e for e in res_edit["errors"])

    # Restore original detail
    with connection.cursor() as cur:
        cur.execute("ALTER TABLE audit_auditlog DISABLE TRIGGER trg_audit_log_no_update")
        cur.execute("UPDATE audit_auditlog SET detail = 'Event #2' WHERE sequence_number = 2")
        cur.execute("ALTER TABLE audit_auditlog ENABLE TRIGGER trg_audit_log_no_update")
    assert verify_audit_integrity()["valid"] is True

    # Test 2: Reorder / gap by deleting middle entry #2
    with connection.cursor() as cur:
        cur.execute("ALTER TABLE audit_auditlog DISABLE TRIGGER trg_audit_log_no_delete")
        cur.execute("DELETE FROM audit_auditlog WHERE sequence_number = 2")
        cur.execute("ALTER TABLE audit_auditlog ENABLE TRIGGER trg_audit_log_no_delete")

    res_gap = verify_audit_integrity()
    assert res_gap["valid"] is False
    assert len(res_gap["errors"]) >= 1


@pytest.mark.django_db(transaction=True)
def test_g5_unexpected_tail_deletion_caught_by_protected_checkpoint(actors):
    for idx in range(1, 4):
        record_audit_event(
            actor=actors["user_a"],
            action=AuditAction.LOGIN,
            outcome=AuditOutcome.SUCCESS,
            detail=f"Tail test #{idx}",
        )
    assert verify_audit_integrity()["valid"] is True

    # Attacker deletes tail entry #3 and resets AuditChainState to #2
    entry2 = AuditLog.objects.get(sequence_number=2)
    with connection.cursor() as cur:
        cur.execute("ALTER TABLE audit_auditlog DISABLE TRIGGER trg_audit_log_no_delete")
        cur.execute("DELETE FROM audit_auditlog WHERE sequence_number = 3")
        cur.execute("ALTER TABLE audit_auditlog ENABLE TRIGGER trg_audit_log_no_delete")
    AuditChainState.objects.filter(pk=1).update(last_sequence=2, last_hash=entry2.current_hash)

    # Even though DB chain 1..2 and AuditChainState look internally consistent,
    # both AuditCheckpoint and external protected checkpoint catch the missing tail #3!
    report = verify_audit_integrity()
    assert report["valid"] is False
    assert any("tail deletion" in e.lower() for e in report["errors"])
