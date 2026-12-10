"""Database-backed login rate limiting to mitigate brute-force attacks."""
import hashlib
from datetime import timedelta
from django.conf import settings
from django.db import transaction
from django.utils import timezone

from apps.accounts.models import LoginRateLimit


def _make_buckets(ip_address: str, email: str) -> list[str]:
    norm_email = (email or "").strip().lower()
    ip_hash = hashlib.sha256(f"ip:{ip_address}".encode("utf-8")).hexdigest()
    pair_hash = hashlib.sha256(f"pair:{ip_address}:{norm_email}".encode("utf-8")).hexdigest()
    return [pair_hash, ip_hash]


def is_login_rate_limited(ip_address: str, email: str) -> bool:
    """Return True if either the IP+email pair or IP bucket is currently locked."""
    now = timezone.now()
    window = timedelta(seconds=settings.LOGIN_RATE_LIMIT_WINDOW_SECONDS)
    buckets = _make_buckets(ip_address, email)
    for record in LoginRateLimit.objects.filter(bucket_key__in=buckets):
        if record.locked_until and record.locked_until > now:
            return True
        if record.window_started_at + window > now and record.failed_count >= settings.LOGIN_RATE_LIMIT_MAX_ATTEMPTS:
            return True
    return False


@transaction.atomic
def record_failed_login(ip_address: str, email: str) -> bool:
    """Increment failure counters atomically; return True if threshold is now exceeded."""
    now = timezone.now()
    window = timedelta(seconds=settings.LOGIN_RATE_LIMIT_WINDOW_SECONDS)
    max_attempts = settings.LOGIN_RATE_LIMIT_MAX_ATTEMPTS
    locked = False

    for key in _make_buckets(ip_address, email):
        # Ensure row exists before acquiring row lock
        LoginRateLimit.objects.get_or_create(
            bucket_key=key,
            defaults={"failed_count": 0, "window_started_at": now},
        )
        record = LoginRateLimit.objects.select_for_update().get(bucket_key=key)
        if record.window_started_at + window <= now:
            record.failed_count = 1
            record.window_started_at = now
            record.locked_until = None
        else:
            record.failed_count += 1
            if record.failed_count >= max_attempts:
                record.locked_until = now + window
                locked = True
        record.save(update_fields=["failed_count", "window_started_at", "locked_until", "updated_at"])
    return locked


@transaction.atomic
def clear_failed_logins(ip_address: str, email: str) -> None:
    """Reset pair rate-limit state upon successful authentication."""
    pair_key = _make_buckets(ip_address, email)[0]
    LoginRateLimit.objects.filter(bucket_key=pair_key).delete()
