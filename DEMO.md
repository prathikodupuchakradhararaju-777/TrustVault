# TrustVault — Live Demonstration Walkthrough (`DEMO.md`)

1. **Start the Application (Local or Render Public URL):**
   - Local Windows:
     ```powershell
     powershell -ExecutionPolicy Bypass -File scripts\start_local.ps1
     ```
     Open `http://127.0.0.1:8000/`.
   - Render Deployment: Open your Render Blueprint HTTPS URL (`https://<service>.onrender.com/`) and verify `/health/` returns `200 {"status": "ok", "database": "connected"}`.

2. **Create Accounts (Two Independent Users):**
   - Register **Owner A** (`owner@example.com`) and **Recipient B** (`recipient@example.com`) at `/auth/register/`.
   - Point out password complexity enforcement and that no role field exists in registration.

3. **Upload a Confidential Document (Owner A):**
   - Sign in as Owner A -> `/dashboard/upload/`.
   - Upload a PDF or PNG (`≤ 20 MB`). Inspect `/documents/<uuid>/` showing SHA-256 checksum, private status, and zero shares.

4. **Verify Default-Deny (G1):**
   - In a second private browser window signed in as Recipient B, visit `/documents/<uuid>/` directly — observe `404` concealment and zero search visibility.

5. **Grant View-Only Permission & Inspect Safe Preview (G3):**
   - Owner A opens `/documents/<uuid>/sharing/`, enters Recipient B's email, chooses **View Only**, and clicks **Grant Access**.
   - Recipient B refreshes `/dashboard/shared/`, opens `/documents/<uuid>/viewer/`, and views the server-rendered PNG preview. Point out there is no Download button and hitting `/api/documents/<uuid>/download/` returns `403`.

6. **Upgrade to Download, Then Revoke Immediately (G2):**
   - Owner A changes permission to **View & Download** -> Recipient B downloads the original file.
   - Owner A clicks **Revoke Immediately** and confirms in the modal.
   - Recipient B refreshes the viewer / download URL -> immediately rejected (`404`) and removed from **Shared With Me**.

7. **Audit Trail & Cryptographic Verification (G5):**
   - Sign in as an Audit Administrator -> `/admin-audit/`.
   - Inspect both `SUCCESS` and `DENIED` events with HMAC chain hashes, then open `/admin-audit/verify/` to display `VERIFIED (VALID)`.
