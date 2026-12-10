"""Authentication, session security, CSRF, and rate-limiting tests."""
import pytest
from django.test import Client

from apps.accounts.models import User


@pytest.mark.django_db
def test_successful_registration_and_argon2_hashing(strong_password):
    client = Client()
    resp = client.post(
        "/auth/register/",
        data={
            "username": "Alice Secure",
            "email": "alice@example.com",
            "password": strong_password,
            "password_confirm": strong_password,
        },
        content_type="application/json",
    )
    assert resp.status_code == 201
    user = User.objects.get(email="alice@example.com")
    assert user.role == User.Role.USER
    assert user.password.startswith("argon2$")


@pytest.mark.django_db
def test_duplicate_email_rejection(actors, strong_password):
    client = Client()
    resp = client.post(
        "/auth/register/",
        data={
            "username": "Duplicate",
            "email": actors["user_a"].email,
            "password": strong_password,
            "password_confirm": strong_password,
        },
        content_type="application/json",
    )
    assert resp.status_code == 409


@pytest.mark.django_db
def test_weak_password_rejection():
    client = Client()
    for weak in ["short", "alllowercase1!", "NoDigitsOrSpecial", "1234567890", "password123!"]:
        resp = client.post(
            "/auth/register/",
            data={
                "username": "WeakTester",
                "email": "weak@example.com",
                "password": weak,
                "password_confirm": weak,
            },
            content_type="application/json",
        )
        assert resp.status_code == 400
    assert not User.objects.filter(email="weak@example.com").exists()


@pytest.mark.django_db
def test_admin_privilege_manipulation_rejected(strong_password):
    client = Client()
    for extra in [
        {"role": "ADMIN"},
        {"is_admin": True},
        {"is_superuser": True},
        {"is_staff": True},
    ]:
        payload = {
            "username": "Escalator",
            "email": "escalator@example.com",
            "password": strong_password,
            "password_confirm": strong_password,
            **extra,
        }
        resp = client.post("/auth/register/", data=payload, content_type="application/json")
        assert resp.status_code == 400
    assert not User.objects.filter(email="escalator@example.com").exists()


@pytest.mark.django_db
def test_login_incorrect_password_and_enumeration_protection(actors):
    client = Client()
    bad_pw = client.post(
        "/auth/login/",
        data={"email": actors["user_a"].email, "password": "WrongPassword!99"},
        content_type="application/json",
    )
    bad_email = client.post(
        "/auth/login/",
        data={"email": "nonexistent@trustvault.test", "password": "WrongPassword!99"},
        content_type="application/json",
    )
    assert bad_pw.status_code == 401
    assert bad_email.status_code == 401
    assert bad_pw.json()["error"] == bad_email.json()["error"]


@pytest.mark.django_db
def test_session_fixation_protection_and_logout_invalidation(actors, strong_password):
    client = Client()
    # Simulate an attacker-known pre-authentication session
    session = client.session
    session["pre_auth_probe"] = "fixated"
    session.save()
    pre_session_key = client.cookies["tv_sessionid"].value

    resp = client.post(
        "/auth/login/",
        data={"email": actors["user_a"].email, "password": strong_password},
        content_type="application/json",
    )
    assert resp.status_code == 200
    post_session_key = client.cookies["tv_sessionid"].value
    assert post_session_key != pre_session_key

    assert client.get("/auth/me/").status_code == 200

    logout_resp = client.post("/auth/logout/", content_type="application/json")
    assert logout_resp.status_code == 200
    assert client.get("/auth/me/").status_code == 401


@pytest.mark.django_db
def test_unauthorized_dashboard_and_api_access():
    client = Client()
    dash = client.get("/dashboard/")
    assert dash.status_code == 302
    assert "/auth/login/" in dash["Location"]
    assert client.get("/api/documents/").status_code == 401
    assert client.get("/auth/me/").status_code == 401


@pytest.mark.django_db
def test_csrf_enforcement_rejects_missing_token(actors, strong_password):
    client = Client(enforce_csrf_checks=True)
    resp = client.post(
        "/auth/login/",
        data={"email": actors["user_a"].email, "password": strong_password},
        content_type="application/json",
    )
    assert resp.status_code == 403


@pytest.mark.django_db
def test_login_rate_limiting(actors, settings):
    settings.LOGIN_RATE_LIMIT_MAX_ATTEMPTS = 3
    client = Client()
    for _ in range(3):
        r = client.post(
            "/auth/login/",
            data={"email": actors["user_a"].email, "password": "BadPassword!123"},
            content_type="application/json",
        )
        assert r.status_code == 401

    locked = client.post(
        "/auth/login/",
        data={"email": actors["user_a"].email, "password": "BadPassword!123"},
        content_type="application/json",
    )
    assert locked.status_code == 429


@pytest.mark.django_db
def test_password_change_invalidates_other_sessions(actors, make_client, strong_password):
    session_one = make_client(actors["user_a"])
    session_two = make_client(actors["user_a"])
    assert session_two.get("/auth/me/").status_code == 200

    new_pw = "BrandNewVault!2026#99"
    chg = session_one.post(
        "/auth/change-password/",
        data={
            "current_password": strong_password,
            "new_password": new_pw,
            "confirm_password": new_pw,
        },
        content_type="application/json",
    )
    assert chg.status_code == 200

    # Session two must immediately be rejected
    assert session_two.get("/auth/me/").status_code == 401
    # Session one remains valid with updated session_version
    assert session_one.get("/auth/me/").status_code == 200
