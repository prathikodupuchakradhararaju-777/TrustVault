"""URL routes for authentication endpoints."""
from django.urls import path
from apps.accounts import views

urlpatterns = [
    path("register/", views.register_view, name="auth_register"),
    path("login/", views.login_view, name="auth_login"),
    path("logout/", views.logout_view, name="auth_logout"),
    path("change-password/", views.change_password_view, name="auth_change_password"),
    path("me/", views.me_view, name="auth_me"),
]
