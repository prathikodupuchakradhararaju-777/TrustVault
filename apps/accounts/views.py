"""Authentication views and endpoints."""
from django.contrib import messages
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError
from django.core.validators import validate_email
from django.db import IntegrityError, transaction
from django.http import HttpRequest, HttpResponse
from django.shortcuts import redirect, render
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from apps.accounts.middleware import SessionValidityMiddleware
from apps.accounts.models import User
from apps.accounts.rate_limit import clear_failed_logins, is_login_rate_limited, record_failed_login
from apps.audit.models import AuditAction, AuditOutcome
from apps.audit.services import record_audit_event
from apps.common.decorators import auth_required
from apps.common.http import api_error, api_ok, get_client_ip, parse_request_data, wants_json


@require_http_methods(["GET", "POST"])
def register_view(request: HttpRequest) -> HttpResponse:
    if request.method == "GET":
        if request.user.is_authenticated:
            return redirect("/dashboard/")
        return render(request, "public/register.html")

    data = parse_request_data(request)
    username = (data.get("username") or "").strip()
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    password_confirm = data.get("password_confirm") or data.get("confirm_password") or ""
    req_id = getattr(request, "request_id", "")
    is_json = wants_json(request)

    def _fail(msg: str, status: int = 400, code: str = "validation_error") -> HttpResponse:
        record_audit_event(
            actor=None,
            actor_identity=email or "anonymous",
            action=AuditAction.SIGNUP,
            outcome=AuditOutcome.FAILURE,
            request_id=req_id,
            detail=msg[:200],
        )
        if is_json:
            return api_error(msg, status=status, code=code)
        messages.error(request, msg)
        return render(request, "public/register.html", {"username": username, "email": email}, status=status)

    # Reject explicit privilege escalation attempts cleanly while never trusting client role fields
    if any(k in data for k in ("role", "is_admin", "is_superuser", "is_staff")):
        record_audit_event(
            actor=None,
            actor_identity=email or "anonymous",
            action=AuditAction.SIGNUP,
            outcome=AuditOutcome.DENIED,
            request_id=req_id,
            detail="Rejected registration containing restricted role/privilege parameters",
        )
        return _fail("Invalid registration parameters supplied.", status=400, code="forbidden_parameter")

    if not username or len(username) < 2 or len(username) > 100:
        return _fail("Display name must be between 2 and 100 characters.")

    try:
        validate_email(email)
    except ValidationError:
        return _fail("Please enter a valid email address.")

    if password != password_confirm:
        return _fail("Password and password confirmation do not match.")

    temp_user = User(username=username, email=email)
    try:
        validate_password(password, user=temp_user)
    except ValidationError as exc:
        return _fail(" ".join(exc.messages))

    if User.objects.filter(email=email).exists():
        return _fail("An account with this email address already exists.", status=409, code="email_exists")

    try:
        with transaction.atomic():
            user = User.objects.create_user(email=email, username=username, password=password)
            record_audit_event(
                actor=user,
                action=AuditAction.SIGNUP,
                outcome=AuditOutcome.SUCCESS,
                request_id=req_id,
                detail="User account registered",
            )
    except IntegrityError:
        return _fail("An account with this email address already exists.", status=409, code="email_exists")

    if is_json:
        return api_ok(
            {
                "message": "Registration successful.",
                "user": {
                    "id": user.id,
                    "username": user.username,
                    "email": user.email,
                    "role": user.role,
                },
            },
            status=201,
        )
    messages.success(request, "Account created successfully. Please log in.")
    return redirect("/auth/login/")


@require_http_methods(["GET", "POST"])
def login_view(request: HttpRequest) -> HttpResponse:
    if request.method == "GET":
        if request.user.is_authenticated:
            return redirect("/dashboard/")
        return render(request, "public/login.html", {"next": request.GET.get("next", "")})

    data = parse_request_data(request)
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    next_url = (data.get("next") or request.GET.get("next") or "").strip()
    ip_address = get_client_ip(request)
    req_id = getattr(request, "request_id", "")
    is_json = wants_json(request)

    if is_login_rate_limited(ip_address, email):
        record_audit_event(
            actor=None,
            actor_identity=email or "anonymous",
            action=AuditAction.LOGIN,
            outcome=AuditOutcome.DENIED,
            request_id=req_id,
            detail="Login blocked by database rate limiter",
        )
        msg = "Too many failed login attempts. Please try again later."
        if is_json:
            return api_error(msg, status=429, code="rate_limited")
        messages.error(request, msg)
        return render(request, "public/login.html", {"email": email}, status=429)

    user = authenticate(request, username=email, password=password)
    if user is None or not user.is_active:
        record_failed_login(ip_address, email)
        record_audit_event(
            actor=None,
            actor_identity=email or "anonymous",
            action=AuditAction.LOGIN,
            outcome=AuditOutcome.FAILURE,
            request_id=req_id,
            detail="Invalid login credentials",
        )
        # Account enumeration protection: identical message for unknown email or wrong password
        msg = "Invalid email or password."
        if is_json:
            return api_error(msg, status=401, code="invalid_credentials")
        messages.error(request, msg)
        return render(request, "public/login.html", {"email": email}, status=401)

    with transaction.atomic():
        clear_failed_logins(ip_address, email)
        # Session fixation protection: rotate session key before binding authenticated identity
        if request.session.session_key:
            request.session.cycle_key()
        login(request, user)
        request.session[SessionValidityMiddleware.SESSION_VERSION_KEY] = user.session_version
        record_audit_event(
            actor=user,
            action=AuditAction.LOGIN,
            outcome=AuditOutcome.SUCCESS,
            request_id=req_id,
            detail="User logged in",
        )

    if is_json:
        return api_ok(
            {
                "message": "Login successful.",
                "user": {
                    "id": user.id,
                    "username": user.username,
                    "email": user.email,
                    "role": user.role,
                },
            }
        )

    # Prevent open-redirect: only allow local relative paths
    if next_url.startswith("/") and not next_url.startswith("//"):
        return redirect(next_url)
    return redirect("/dashboard/")


@require_POST
@auth_required
def logout_view(request: HttpRequest) -> HttpResponse:
    req_id = getattr(request, "request_id", "")
    is_json = wants_json(request)
    user = request.user
    with transaction.atomic():
        record_audit_event(
            actor=user,
            action=AuditAction.LOGOUT,
            outcome=AuditOutcome.SUCCESS,
            request_id=req_id,
            detail="User logged out",
        )
        logout(request)

    if is_json:
        return api_ok({"message": "Logged out successfully."})
    messages.success(request, "You have been logged out securely.")
    return redirect("/")


@require_POST
@auth_required
def change_password_view(request: HttpRequest) -> HttpResponse:
    data = parse_request_data(request)
    current_password = data.get("current_password") or ""
    new_password = data.get("new_password") or ""
    confirm_password = data.get("confirm_password") or data.get("new_password_confirm") or ""
    req_id = getattr(request, "request_id", "")
    is_json = wants_json(request)
    user: User = request.user

    def _fail(msg: str, status: int = 400) -> HttpResponse:
        record_audit_event(
            actor=user,
            action=AuditAction.PASSWORD_CHANGE,
            outcome=AuditOutcome.FAILURE,
            request_id=req_id,
            detail=msg[:200],
        )
        if is_json:
            return api_error(msg, status=status, code="password_change_failed")
        messages.error(request, msg)
        return redirect("/dashboard/profile/")

    if not user.check_password(current_password):
        return _fail("Current password is incorrect.", status=400)

    if new_password != confirm_password:
        return _fail("New password and confirmation do not match.", status=400)

    try:
        validate_password(new_password, user=user)
    except ValidationError as exc:
        return _fail(" ".join(exc.messages), status=400)

    with transaction.atomic():
        locked_user = User.objects.select_for_update().get(pk=user.pk)
        locked_user.set_password(new_password)
        locked_user.session_version += 1
        locked_user.save(update_fields=["password", "session_version"])
        record_audit_event(
            actor=locked_user,
            action=AuditAction.PASSWORD_CHANGE,
            outcome=AuditOutcome.SUCCESS,
            request_id=req_id,
            detail="Password updated and prior sessions invalidated",
        )

    # Rotate current session and bind the new session_version; all other sessions fail SessionValidityMiddleware
    request.session.cycle_key()
    login(request, locked_user)
    request.session[SessionValidityMiddleware.SESSION_VERSION_KEY] = locked_user.session_version

    if is_json:
        return api_ok({"message": "Password changed successfully. Previous sessions have been invalidated."})
    messages.success(request, "Password updated. All other active sessions have been invalidated.")
    return redirect("/dashboard/profile/")


@require_GET
@auth_required
def me_view(request: HttpRequest) -> HttpResponse:
    user: User = request.user
    return api_ok(
        {
            "user": {
                "id": user.id,
                "username": user.username,
                "email": user.email,
                "role": user.role,
                "created_at": user.created_at.isoformat(),
                "last_login": user.last_login.isoformat() if user.last_login else None,
            }
        }
    )
