"""Cryptographic HMAC-SHA-256 audit logging, checkpointing, and integrity verification."""
from datetime import datetime, timezone
import hashlib
import hmac
import json
import logging
from pathlib import Path
import threading
import urllib.request
import uuid

from django.conf import settings
from django.db import connection, transaction

from apps.audit.models import AuditAction, AuditChainState, AuditCheckpoint, AuditLog, AuditOutcome

logger = logging.getLogger(__name__)

GENESIS_HASH = "0" * 64
_CHECKPOINT_LOCK = threading.Lock()


def _format_utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def compute_entry_hmac(
    *,
    sequence_number: int,
    event_id: str,
    actor_id: int | None,
    actor_identity: str,
    action: str,
    outcome: str,
    document_id: str | None,
    affected_user_id: int | None,
    previous_permission: str | None,
    updated_permission: str | None,
    timestamp_iso: str,
    request_id: str,
    detail: str,
    previous_hash: str,
) -> str:
    """Compute deterministic HMAC-SHA-256 digest using canonical JSON serialization."""
    secret = settings.AUDIT_HMAC_SECRET
    if not secret:
        raise RuntimeError("AUDIT_HMAC_SECRET is unavailable; refusing to write unauthenticated audit entry.")
    payload = {
        "sequence_number": sequence_number,
        "event_id": str(event_id),
        "actor_id": actor_id,
        "actor_identity": actor_identity,
        "action": action,
        "outcome": outcome,
        "document_id": str(document_id) if document_id else None,
        "affected_user_id": affected_user_id,
        "previous_permission": previous_permission,
        "updated_permission": updated_permission,
        "timestamp": timestamp_iso,
        "request_id": request_id or "",
        "detail": detail or "",
        "previous_hash": previous_hash,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


def compute_checkpoint_hmac(sequence_number: int, event_hash: str) -> str:
    """Compute HMAC protecting a checkpoint record from silent rollback or forgery."""
    secret = settings.AUDIT_HMAC_SECRET
    canonical = json.dumps(
        {"sequence_number": sequence_number, "event_hash": event_hash},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


def _persist_external_checkpoint(sequence_number: int, event_hash: str, checkpoint_hmac: str) -> None:
    """Monotonically write HMAC-signed checkpoint outside PostgreSQL after transaction commit."""
    checkpoint_path = Path(settings.AUDIT_CHECKPOINT_FILE)
    checkpoint_path.parent.mkdir(parents=True, exist_ok=True)
    with _CHECKPOINT_LOCK:
        current_seq = 0
        if checkpoint_path.exists():
            try:
                existing = json.loads(checkpoint_path.read_text(encoding="utf-8"))
                current_seq = int(existing.get("sequence_number", 0))
            except (ValueError, OSError, TypeError):
                current_seq = 0
        if sequence_number <= current_seq:
            return
        data = {
            "sequence_number": sequence_number,
            "event_hash": event_hash,
            "checkpoint_hmac": checkpoint_hmac,
            "updated_at": _format_utc_iso(datetime.now(timezone.utc)),
        }
        tmp_path = checkpoint_path.with_suffix(".tmp")
        tmp_path.write_text(json.dumps(data, sort_keys=True), encoding="utf-8")
        tmp_path.replace(checkpoint_path)

    checkpoint_url = getattr(settings, "AUDIT_CHECKPOINT_URL", "")
    if checkpoint_url:
        try:
            req = urllib.request.Request(
                checkpoint_url,
                data=json.dumps(
                    {
                        "sequence_number": sequence_number,
                        "event_hash": event_hash,
                        "checkpoint_hmac": checkpoint_hmac,
                    }
                ).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            urllib.request.urlopen(req, timeout=2)
        except Exception as exc:
            logger.warning("External checkpoint webhook push failed: %s", exc)


def record_audit_event(
    *,
    actor=None,
    actor_identity: str | None = None,
    action: str,
    outcome: str = AuditOutcome.SUCCESS,
    document_id=None,
    affected_user=None,
    affected_user_id: int | None = None,
    affected_identity: str = "",
    previous_permission: str | None = None,
    updated_permission: str | None = None,
    request_id: str = "",
    detail: str = "",
) -> AuditLog:
    """Append a single tamper-evident audit entry under chain-head row lock."""
    actor_id = getattr(actor, "id", None) if actor is not None and getattr(actor, "is_authenticated", True) else None
    resolved_actor_identity = actor_identity or (getattr(actor, "email", None) if actor_id else None) or "anonymous"
    resolved_affected_id = getattr(affected_user, "id", None) if affected_user is not None else affected_user_id
    resolved_affected_identity = (
        getattr(affected_user, "email", "") if affected_user is not None else affected_identity
    )
    sanitized_detail = (detail or "")[:255]
    sanitized_req_id = (request_id or "")[:64]

    with transaction.atomic():
        with connection.cursor() as cur:
            cur.execute(
                "INSERT INTO audit_auditchainstate "
                "(id, last_sequence, last_hash, last_verified_status, last_verified_detail) "
                "VALUES (1, 0, %s, 'UNVERIFIED', '') ON CONFLICT (id) DO NOTHING",
                [GENESIS_HASH],
            )
        state = AuditChainState.objects.select_for_update().get(pk=1)
        next_seq = state.last_sequence + 1
        prev_hash = state.last_hash
        event_uuid = uuid.uuid4()
        now_utc = datetime.now(timezone.utc)
        ts_iso = _format_utc_iso(now_utc)

        current_hash = compute_entry_hmac(
            sequence_number=next_seq,
            event_id=str(event_uuid),
            actor_id=actor_id,
            actor_identity=resolved_actor_identity,
            action=action,
            outcome=outcome,
            document_id=str(document_id) if document_id else None,
            affected_user_id=resolved_affected_id,
            previous_permission=previous_permission,
            updated_permission=updated_permission,
            timestamp_iso=ts_iso,
            request_id=sanitized_req_id,
            detail=sanitized_detail,
            previous_hash=prev_hash,
        )

        entry = AuditLog.objects.create(
            sequence_number=next_seq,
            event_id=event_uuid,
            actor=actor if actor_id else None,
            actor_id_snapshot=actor_id,
            actor_identity=resolved_actor_identity[:255],
            action=action,
            outcome=outcome,
            document_id=document_id,
            affected_user_id=resolved_affected_id,
            affected_identity=(resolved_affected_identity or "")[:255],
            previous_permission=previous_permission,
            updated_permission=updated_permission,
            timestamp=now_utc,
            request_id=sanitized_req_id,
            detail=sanitized_detail,
            previous_hash=prev_hash,
            current_hash=current_hash,
        )

        state.last_sequence = next_seq
        state.last_hash = current_hash
        state.save(update_fields=["last_sequence", "last_hash"])

        ckpt_hmac = compute_checkpoint_hmac(next_seq, current_hash)
        AuditCheckpoint.objects.create(
            sequence_number=next_seq,
            event_hash=current_hash,
            checkpoint_hmac=ckpt_hmac,
        )

        transaction.on_commit(
            lambda seq=next_seq, h=current_hash, c=ckpt_hmac: _persist_external_checkpoint(seq, h, c)
        )
        return entry


def verify_audit_integrity(*, update_state: bool = True) -> dict:
    """Verify the entire AuditLog HMAC-SHA-256 chain, AuditChainState, and protected checkpoint."""
    errors: list[str] = []
    expected_seq = 1
    expected_prev_hash = GENESIS_HASH
    checked = 0
    last_entry = None
    entries_by_seq: dict[int, str] = {}

    for entry in AuditLog.objects.order_by("sequence_number").iterator(chunk_size=500):
        checked += 1
        if entry.sequence_number != expected_seq:
            errors.append(
                f"Sequence gap or reordering at entry id={entry.id}: expected {expected_seq}, got {entry.sequence_number}."
            )
            expected_seq = entry.sequence_number
        if not hmac.compare_digest(entry.previous_hash, expected_prev_hash):
            errors.append(
                f"Broken previous_hash link at sequence #{entry.sequence_number}."
            )

        ts_iso = _format_utc_iso(entry.timestamp)
        recomputed = compute_entry_hmac(
            sequence_number=entry.sequence_number,
            event_id=str(entry.event_id),
            actor_id=entry.actor_id_snapshot,
            actor_identity=entry.actor_identity,
            action=entry.action,
            outcome=entry.outcome,
            document_id=str(entry.document_id) if entry.document_id else None,
            affected_user_id=entry.affected_user_id,
            previous_permission=entry.previous_permission,
            updated_permission=entry.updated_permission,
            timestamp_iso=ts_iso,
            request_id=entry.request_id,
            detail=entry.detail,
            previous_hash=entry.previous_hash,
        )
        if not hmac.compare_digest(recomputed, entry.current_hash):
            errors.append(
                f"HMAC tamper mismatch at sequence #{entry.sequence_number} (event {entry.event_id})."
            )

        entries_by_seq[entry.sequence_number] = entry.current_hash
        expected_prev_hash = entry.current_hash
        expected_seq += 1
        last_entry = entry

    head_seq = last_entry.sequence_number if last_entry else 0
    head_hash = last_entry.current_hash if last_entry else GENESIS_HASH

    state = AuditChainState.objects.filter(pk=1).first()
    if state:
        if state.last_sequence != head_seq or not hmac.compare_digest(state.last_hash, head_hash):
            errors.append(
                f"AuditChainState head mismatch (state seq={state.last_sequence}, log seq={head_seq})."
            )
    elif checked > 0:
        errors.append("AuditChainState record is missing while audit entries exist.")

    # Verify latest DB checkpoint
    db_ckpt = AuditCheckpoint.objects.order_by("-sequence_number", "-id").first()
    if db_ckpt:
        expected_ckpt_hmac = compute_checkpoint_hmac(db_ckpt.sequence_number, db_ckpt.event_hash)
        if not hmac.compare_digest(expected_ckpt_hmac, db_ckpt.checkpoint_hmac):
            errors.append("Database AuditCheckpoint HMAC verification failed.")
        if db_ckpt.sequence_number > head_seq:
            errors.append(
                f"Tail deletion detected against DB checkpoint: checkpoint seq={db_ckpt.sequence_number}, log seq={head_seq}."
            )
        elif db_ckpt.sequence_number in entries_by_seq and not hmac.compare_digest(
            entries_by_seq[db_ckpt.sequence_number], db_ckpt.event_hash
        ):
            errors.append("Database AuditCheckpoint hash does not match audit log entry.")

    # Verify external protected checkpoint file (if present on filesystem)
    checkpoint_seq = db_ckpt.sequence_number if db_ckpt else None
    checkpoint_verified = False
    external_checkpoint_present = False
    checkpoint_path = Path(settings.AUDIT_CHECKPOINT_FILE)
    if checkpoint_path.exists():
        external_checkpoint_present = True
        try:
            ext = json.loads(checkpoint_path.read_text(encoding="utf-8"))
            checkpoint_seq = int(ext["sequence_number"])
            ext_hash = str(ext["event_hash"])
            ext_hmac = str(ext["checkpoint_hmac"])
            expected_ext_hmac = compute_checkpoint_hmac(checkpoint_seq, ext_hash)
            if not hmac.compare_digest(expected_ext_hmac, ext_hmac):
                errors.append("External audit checkpoint HMAC is invalid or forged.")
            elif checkpoint_seq > head_seq:
                errors.append(
                    f"Unexpected audit tail deletion detected: external checkpoint expects sequence #{checkpoint_seq}, "
                    f"but database ends at #{head_seq}."
                )
            elif checkpoint_seq > 0 and (
                checkpoint_seq not in entries_by_seq
                or not hmac.compare_digest(entries_by_seq[checkpoint_seq], ext_hash)
            ):
                errors.append(
                    f"External checkpoint hash mismatch at sequence #{checkpoint_seq}."
                )
            else:
                checkpoint_verified = True
        except (ValueError, KeyError, OSError, TypeError) as exc:
            errors.append(f"External checkpoint could not be parsed: {exc}")
    else:
        # On ephemeral web containers (e.g. Render Free), verify against persistent DB AuditCheckpoint
        if head_seq == 0:
            checkpoint_verified = True
        elif db_ckpt is not None and db_ckpt.sequence_number == head_seq and not errors:
            checkpoint_verified = True

    valid = len(errors) == 0
    now_utc = datetime.now(timezone.utc)
    if update_state and state is not None:
        state.last_verified_at = now_utc
        state.last_verified_status = "VALID" if valid else "TAMPERED"
        state.last_verified_detail = "All entries and checkpoints verified." if valid else "; ".join(errors)[:255]
        state.save(update_fields=["last_verified_at", "last_verified_status", "last_verified_detail"])

    return {
        "valid": valid,
        "status": "VALID" if valid else "TAMPERED",
        "checked_entries": checked,
        "head_sequence": head_seq,
        "head_hash": head_hash,
        "checkpoint_sequence": checkpoint_seq,
        "checkpoint_verified": checkpoint_verified,
        "external_checkpoint_present": external_checkpoint_present,
        "errors": errors,
        "verified_at": _format_utc_iso(now_utc),
    }


def serialize_audit_entry(entry: AuditLog) -> dict:
    return {
        "sequence_number": entry.sequence_number,
        "event_id": str(entry.event_id),
        "actor_id": entry.actor_id_snapshot,
        "actor_identity": entry.actor_identity,
        "action": entry.action,
        "outcome": entry.outcome,
        "document_id": str(entry.document_id) if entry.document_id else None,
        "affected_user_id": entry.affected_user_id,
        "affected_identity": entry.affected_identity,
        "previous_permission": entry.previous_permission,
        "updated_permission": entry.updated_permission,
        "timestamp": _format_utc_iso(entry.timestamp),
        "request_id": entry.request_id,
        "detail": entry.detail,
        "previous_hash": entry.previous_hash,
        "current_hash": entry.current_hash,
    }
