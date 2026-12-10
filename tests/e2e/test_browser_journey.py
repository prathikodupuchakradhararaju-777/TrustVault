"""Real multi-browser end-to-end tests using Playwright + live Django/PostgreSQL server."""
from pathlib import Path
from playwright.sync_api import sync_playwright
import pytest

from apps.accounts.models import User
from tests.conftest import build_valid_pdf_bytes


def _launch_browser(p):
    for channel in ("msedge", "chrome"):
        try:
            return p.chromium.launch(channel=channel, headless=True)
        except Exception:
            continue
    return p.chromium.launch(headless=True)


@pytest.mark.django_db(transaction=True)
def test_full_browser_security_journey(live_server, tmp_path, strong_password):
    base_url = live_server.url
    admin_email = "e2e.admin@trustvault.test"
    User.objects.create_admin_user(email=admin_email, username="E2E Admin", password=strong_password)

    pdf_path = tmp_path / "e2e_confidential.pdf"
    pdf_path.write_bytes(build_valid_pdf_bytes("E2E Confidential Board Deck", pages=2))

    screenshots_dir = Path("docs/screenshots")
    screenshots_dir.mkdir(parents=True, exist_ok=True)

    console_errors: list[str] = []
    page_errors: list[str] = []

    def _attach_listeners(page):
        page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
        page.on("pageerror", lambda err: page_errors.append(str(err)))

    with sync_playwright() as p:
        browser = _launch_browser(p)
        try:
            ctx_owner = browser.new_context(viewport={"width": 1366, "height": 840})
            ctx_recipient = browser.new_context(viewport={"width": 1366, "height": 840})
            ctx_admin = browser.new_context(viewport={"width": 1366, "height": 840})

            owner_page = ctx_owner.new_page()
            recip_page = ctx_recipient.new_page()
            admin_page = ctx_admin.new_page()
            for pg in (owner_page, recip_page, admin_page):
                _attach_listeners(pg)

            # 1. Landing page screenshot
            owner_page.goto(f"{base_url}/", wait_until="networkidle")
            assert "Confidential by default" in owner_page.content()
            owner_page.screenshot(path=str(screenshots_dir / "landing.png"), full_page=True)

            # 2. Register Owner + Recipient via real UI forms
            for pg, name, email in [
                (owner_page, "E2E Owner", "e2e.owner@trustvault.test"),
                (recip_page, "E2E Recipient", "e2e.recipient@trustvault.test"),
            ]:
                pg.goto(f"{base_url}/auth/register/", wait_until="networkidle")
                pg.fill("#id_username", name)
                pg.fill("#id_email", email)
                pg.fill("#id_password", strong_password)
                pg.fill("#id_password_confirm", strong_password)
                pg.click("button[type='submit']")
                pg.wait_for_url("**/auth/login/**")

            # 3. Login Owner & Recipient
            owner_page.fill("#id_email", "e2e.owner@trustvault.test")
            owner_page.fill("#id_password", strong_password)
            owner_page.click("button[type='submit']")
            owner_page.wait_for_url("**/dashboard/**")

            recip_page.goto(f"{base_url}/auth/login/", wait_until="networkidle")
            recip_page.fill("#id_email", "e2e.recipient@trustvault.test")
            recip_page.fill("#id_password", strong_password)
            recip_page.click("button[type='submit']")
            recip_page.wait_for_url("**/dashboard/**")

            # 4. Owner uploads PDF through Upload UI
            owner_page.goto(f"{base_url}/dashboard/upload/", wait_until="networkidle")
            owner_page.fill("#id_title", "E2E Board Deck")
            owner_page.fill("#id_description", "Restricted confidential presentation")
            owner_page.set_input_files("#id_file", str(pdf_path))
            owner_page.click("#tv-upload-submit")
            owner_page.wait_for_url("**/documents/*/")
            doc_url = owner_page.url
            doc_id = doc_url.rstrip("/").split("/")[-1]
            owner_page.screenshot(path=str(screenshots_dir / "document_details.png"), full_page=True)

            # 5. Owner opens Dashboard screenshot
            owner_page.goto(f"{base_url}/dashboard/", wait_until="networkidle")
            owner_page.screenshot(path=str(screenshots_dir / "dashboard.png"), full_page=True)

            # 6. Owner shares with Recipient as VIEW ONLY
            owner_page.goto(f"{base_url}/documents/{doc_id}/sharing/", wait_until="networkidle")
            owner_page.fill("#share-email", "e2e.recipient@trustvault.test")
            owner_page.select_option("#share-permission", "VIEW")
            owner_page.click("#tv-share-submit")
            owner_page.wait_for_selector("td >> text=e2e.recipient@trustvault.test")
            owner_page.screenshot(path=str(screenshots_dir / "sharing.png"), full_page=True)

            # 7. Recipient views Shared With Me and opens Secure Document Viewer (VIEW ONLY)
            recip_page.goto(f"{base_url}/dashboard/shared/", wait_until="networkidle")
            assert "E2E Board Deck" in recip_page.content()
            recip_page.goto(f"{base_url}/documents/{doc_id}/viewer/", wait_until="networkidle")
            recip_page.wait_for_selector(".viewer-image")
            assert "Download Original" not in recip_page.content()
            recip_page.screenshot(path=str(screenshots_dir / "viewer_view_only.png"), full_page=True)

            # Direct download attempt by View-Only recipient is rejected (403)
            dl_view_only = recip_page.request.get(f"{base_url}/api/documents/{doc_id}/download/")
            assert dl_view_only.status == 403

            # 8. Owner upgrades permission to DOWNLOAD -> Recipient can download
            owner_page.select_option("[data-perm-select]", "DOWNLOAD")
            owner_page.wait_for_timeout(400)
            dl_allowed = recip_page.request.get(f"{base_url}/api/documents/{doc_id}/download/")
            assert dl_allowed.status == 200
            assert dl_allowed.body().startswith(b"%PDF-")

            # 9. Owner revokes Recipient immediately via modal confirmation
            owner_page.click("[data-revoke-btn]")
            owner_page.click("#tv-modal-confirm")
            owner_page.wait_for_selector(".badge-denied >> text=REVOKED")

            # 10. Recipient immediately denied on viewer, preview, download, and Shared With Me
            assert recip_page.request.get(f"{base_url}/api/documents/{doc_id}/preview/1/").status == 404
            assert recip_page.request.get(f"{base_url}/api/documents/{doc_id}/download/").status == 404
            recip_page.goto(f"{base_url}/dashboard/shared/", wait_until="networkidle")
            assert "E2E Board Deck" not in recip_page.content()

            # 11. Admin logs in and verifies Audit Integrity
            admin_page.goto(f"{base_url}/auth/login/", wait_until="networkidle")
            admin_page.fill("#id_email", admin_email)
            admin_page.fill("#id_password", strong_password)
            admin_page.click("button[type='submit']")
            admin_page.wait_for_url("**/dashboard/**")

            admin_page.goto(f"{base_url}/admin-audit/", wait_until="networkidle")
            admin_page.screenshot(path=str(screenshots_dir / "admin_audit.png"), full_page=True)
            admin_page.goto(f"{base_url}/admin-audit/verify/", wait_until="networkidle")
            assert "VERIFIED (VALID)" in admin_page.content()
            admin_page.screenshot(path=str(screenshots_dir / "audit_verify.png"), full_page=True)
        finally:
            browser.close()

    assert console_errors == [], f"Unexpected browser console errors: {console_errors}"
    assert page_errors == [], f"Unexpected uncaught page errors: {page_errors}"
