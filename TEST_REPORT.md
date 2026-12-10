# TrustVault — Automated Test Execution Report (`TEST_REPORT.md`)

**Execution Environment:**
- OS: Windows 11 (Python 3.12.10)
- Database: Real PostgreSQL 17.12 (`test_trustvault` isolated database + `test_render_managed_sim` non-superuser managed DB simulation)
- Dependency Check: `python -m pip check` → `No broken requirements found.`
- Deploy Check: `python manage.py check --deploy --fail-level ERROR` (under `DJANGO_DEBUG=False`, `RENDER_EXTERNAL_HOSTNAME`, Base64 secrets, HTTPS settings) → exit code `0`
- CI-Mode Regression Run (`DJANGO_DEBUG=False`, `RENDER_EXTERNAL_HOSTNAME=trustvault-ci.onrender.com`, `collectstatic`, `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python -m pytest -p django -v`) → **36 passed, 0 failed, 0 skipped** (`140.37s`)
- Test Runner: `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python -m pytest -p django -v`
- Browser Engine: Microsoft Edge / Chromium via Playwright `sync_api` against `live_server`
- Mocks of Authz / Permissions / Audit / DB: **None (0)**

## Summary

| Metric | Count |
|---|---:|
| **Total Tests Executed** | **36** |
| **Passed** | **36** |
| **Failed** | **0** |
| **Skipped** | **0** |
| **Errors** | **0** |

## Suite Breakdown

### Authentication (`tests/authentication/test_auth.py`) — 10/10 PASSED
1. `test_successful_registration_and_argon2_hashing` — PASSED
2. `test_duplicate_email_rejection` — PASSED
3. `test_weak_password_rejection` — PASSED
4. `test_admin_privilege_manipulation_rejected` — PASSED
5. `test_login_incorrect_password_and_enumeration_protection` — PASSED
6. `test_session_fixation_protection_and_logout_invalidation` — PASSED
7. `test_unauthorized_dashboard_and_api_access` — PASSED
8. `test_csrf_enforcement_rejects_missing_token` — PASSED
9. `test_login_rate_limiting` — PASSED
10. `test_password_change_invalidates_other_sessions` — PASSED

### File Security & Integrity (`tests/documents/test_file_security.py`) — 6/6 PASSED
11. `test_valid_uploads_and_checksum_verification` — PASSED
12. `test_reject_unsupported_and_malicious_extensions` — PASSED
13. `test_reject_oversized_and_empty_files` — PASSED
14. `test_reject_mime_mismatch_renamed_malicious_and_malformed_files` — PASSED
15. `test_reject_path_traversal_filenames` — PASSED
16. `test_file_integrity_tamper_detection_and_access_after_deletion` — PASSED

### Mandatory Guarantees G1–G4 (`tests/authorization/test_guarantees_g1_g2_g3_g4.py`) — 5/5 PASSED
17. `test_g1_no_unauthorized_access_and_idor_prevention` — PASSED
18. `test_g2_immediate_revocation_and_cache_headers` — PASSED
19. `test_g2_downgrade_download_to_view_takes_effect_immediately` — PASSED
20. `test_g3_permission_levels_and_safe_preview_bytes` — PASSED
21. `test_g4_ownership_and_admin_content_isolation` — PASSED

### Mandatory Guarantee G5 Audit Trail (`tests/audit/test_audit_trail.py`) — 6/6 PASSED
22. `test_g5_audit_write_failure_prevents_protected_operations` — PASSED
23. `test_g5_api_audit_mutation_and_deletion_rejected` — PASSED
24. `test_g5_exact_audit_counts_no_double_logging_and_survival` — PASSED
25. `test_g5_postgresql_runtime_role_and_trigger_protections` — PASSED
26. `test_g5_tamper_detection_edit_remove_reorder_and_tail_deletion` — PASSED
27. `test_g5_unexpected_tail_deletion_caught_by_protected_checkpoint` — PASSED

### PostgreSQL Concurrency (`tests/concurrency/test_concurrency.py`) — 2/2 PASSED
28. `test_concurrent_audit_logging_preserves_hash_chain` — PASSED
29. `test_concurrent_access_and_revocation_serialization` — PASSED

### Render Deployment & Managed PostgreSQL Regression (`tests/deployment/test_render_deployment.py`) — 6/6 PASSED
30. `test_render_blueprint_consistency_and_free_plan` — PASSED
31. `test_dockerfile_entrypoint_lf_and_gunicorn_dynamic_port` — PASSED
32. `test_render_hostname_csrf_base64_secrets_and_deploy_check` — PASSED
33. `test_production_settings_reject_wildcard_and_unseparated_credentials` — PASSED
34. `test_managed_postgres_non_superuser_bootstrap_idempotency_and_failure` — PASSED
35. `test_required_end_to_end_abc_workflow_and_ephemeral_checkpoint` — PASSED

### Real Multi-Browser E2E (`tests/e2e/test_browser_journey.py`) — 1/1 PASSED
36. `test_full_browser_security_journey` — PASSED (0 console errors, 0 uncaught page errors)
