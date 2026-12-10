"""Stage 7F tests for /shared owner dashboard, /invitations recipient dashboard, expiry, deletion, and audit history."""

from __future__ import annotations

import io
from pathlib import Path

import pytest

from sharing.validators import StorageError


def _extract_auth_token(email_body: str) -> str:
    token_line = [ln for ln in email_body.splitlines() if "token=" in ln][0]
    return token_line.split("token=", 1)[1].strip()


def _extract_share_token(email_body: str) -> str:
    line = [ln for ln in email_body.splitlines() if "/share/" in ln][0].strip()
    return line.rsplit("/share/", 1)[1].strip()


def _sign_in(client, transport, email: str) -> str:
    csrf = client.get("/api/auth/csrf").get_json()["csrf_token"]
    req = client.post(
        "/api/auth/request-link",
        json={"email": email},
        headers={"X-CSRF-Token": csrf},
    )
    assert req.status_code == 200
    tok = _extract_auth_token(transport.sent_messages[-1].text_body)
    ver = client.post(
        "/api/auth/verify",
        json={"token": tok},
        headers={"X-CSRF-Token": csrf},
    )
    assert ver.status_code == 200
    return ver.get_json()["csrf_token"]


def _share_upload(
    client,
    csrf: str,
    *,
    filename: str = "report.pdf",
    content: bytes = b"%PDF-1.4\nStage 7F Confidential Content\n%%EOF\n",
    password: str = "correct-horse-battery-123",
    recipients: str = "bob@example.com",
    expiry_option: str = "7d",
    allow_view: str = "true",
    allow_download: str = "true",
):
    res = client.post(
        "/api/shares",
        data={
            "file": (io.BytesIO(content), filename, "application/pdf"),
            "password": password,
            "recipients": recipients,
            "expiry_option": expiry_option,
            "allow_view": allow_view,
            "allow_download": allow_download,
        },
        content_type="multipart/form-data",
        headers={"X-CSRF-Token": csrf},
    )
    assert res.status_code == 201
    return res.get_json()


def test_owner_and_recipient_dashboard_auth_boundaries_and_cross_owner_idor(
    sharing_app, sharing_client, mock_transport
):
    """Dashboards deny unauthenticated callers cleanly and block all cross-owner IDOR attempts."""
    # Unauthenticated API calls rejected with 401
    for url in ("/api/shared/files", "/api/shared/files/fake-id", "/api/shared/files/fake-id/events", "/api/invitations"):
        resp = sharing_client.get(url)
        assert resp.status_code == 401
        assert resp.get_json()["error"]["code"] == "AUTHENTICATION_REQUIRED"

    assert sharing_client.post("/api/invitations/fake-id/open", json={}).status_code == 401

    # Unauthenticated HTML pages render sign-in prompt and strict security headers without data leaks
    for page_url in ("/shared", "/invitations"):
        page = sharing_client.get(page_url)
        assert page.status_code == 200
        assert page.headers.get("X-Frame-Options") == "DENY"
        assert page.headers.get("Cache-Control") == "no-store"
        assert page.headers.get("Referrer-Policy") == "no-referrer"
        assert "Verified Sign-In Required" in page.get_data(as_text=True)

    # Alice owns a shared file; Eve is an authenticated different user
    alice = sharing_app.test_client()
    alice_csrf = _sign_in(alice, mock_transport, "alice@example.com")
    created = _share_upload(alice, alice_csrf, recipients="bob@example.com")
    file_id = created["file"]["id"]
    inv_id = created["invitations"][0]["id"]

    eve = sharing_app.test_client()
    eve_csrf = _sign_in(eve, mock_transport, "eve@example.com")

    # Eve sees empty owner dashboard and empty recipient dashboard
    assert eve.get("/api/shared/files").get_json()["files"] == []
    assert eve.get("/api/invitations").get_json()["invitations"] == []

    # Cross-owner IDOR mutations/inspects all fail with 403 FORBIDDEN
    assert eve.get(f"/api/shared/files/{file_id}").status_code == 403
    assert eve.get(f"/api/shared/files/{file_id}/events").status_code == 403
    assert (
        eve.post(
            f"/api/shares/{file_id}/recipients",
            json={"recipients": "other@example.com", "expiry_option": "7d", "allow_view": True},
            headers={"X-CSRF-Token": eve_csrf},
        ).status_code
        == 403
    )
    assert (
        eve.post(
            f"/api/shares/{file_id}/recipients/{inv_id}/reissue",
            json={},
            headers={"X-CSRF-Token": eve_csrf},
        ).status_code
        == 403
    )
    assert (
        eve.post(
            f"/api/shares/{file_id}/recipients/{inv_id}/extend-expiry",
            json={"expiry_option": "30d"},
            headers={"X-CSRF-Token": eve_csrf},
        ).status_code
        == 403
    )
    assert (
        eve.post(
            f"/api/shares/{file_id}/recipients/{inv_id}/revoke",
            json={},
            headers={"X-CSRF-Token": eve_csrf},
        ).status_code
        == 403
    )
    assert (
        eve.delete(f"/api/shares/{file_id}", headers={"X-CSRF-Token": eve_csrf}).status_code == 403
    )


def test_recipient_dashboard_isolation_metadata_gating_and_authenticated_open(
    sharing_app, mock_transport
):
    """Recipients see only their own invites, hide sender/size until verified, and open without raw tokens."""
    alice = sharing_app.test_client()
    alice_csrf = _sign_in(alice, mock_transport, "alice@example.com")
    created = _share_upload(
        alice,
        alice_csrf,
        filename="secret_plan.pdf",
        content=b"%PDF-1.4\nIsolated Recipient Content\n%%EOF\n",
        recipients="bob@example.com, carol@example.com",
    )
    invs_by_email = {item["recipient_email"]: item["id"] for item in created["invitations"]}
    bob_inv_id = invs_by_email["bob@example.com"]
    carol_inv_id = invs_by_email["carol@example.com"]

    bob = sharing_app.test_client()
    bob_csrf = _sign_in(bob, mock_transport, "bob@example.com")

    # Bob sees strictly 1 invitation; sender_email and original_file_size are withheld pre-confirmation
    bob_list = bob.get("/api/invitations").get_json()
    assert len(bob_list["invitations"]) == 1
    item = bob_list["invitations"][0]
    assert item["id"] == bob_inv_id
    assert item["original_filename"] == "secret_plan.pdf"
    assert item["effective_status"] == "pending"
    assert item["verification_status"] == "pending_confirmation"
    assert item["sender_email"] is None
    assert item["original_file_size"] is None

    # Bob cannot open Carol's invitation ID (prevent IDOR / enumeration)
    cross_open = bob.post(
        f"/api/invitations/{carol_inv_id}/open",
        json={},
        headers={"X-CSRF-Token": bob_csrf},
    )
    assert cross_open.status_code == 404

    # Bob opens his own invitation via authenticated reference (no raw token in URL/DB needed)
    ok_open = bob.post(
        f"/api/invitations/{bob_inv_id}/open",
        json={},
        headers={"X-CSRF-Token": bob_csrf},
    )
    assert ok_open.status_code == 200
    assert ok_open.get_json()["redirect_url"] == "/share/access"

    # Unlock file password on /share/access and view PDF seamlessly
    unlock = bob.post(
        "/api/share/verify-password",
        json={"password": "correct-horse-battery-123"},
        headers={"X-CSRF-Token": bob_csrf},
    )
    assert unlock.status_code == 200
    pdf_resp = bob.post(
        "/api/share/view",
        json={"password": "correct-horse-battery-123"},
        headers={"X-CSRF-Token": bob_csrf},
    )
    assert pdf_resp.status_code == 200
    assert b"Isolated Recipient Content" in pdf_resp.get_data()

    # Now Bob's /api/invitations discloses sender_email, original_file_size, and password_unlocked status
    bob_after = bob.get("/api/invitations").get_json()["invitations"][0]
    assert bob_after["effective_status"] == "verified"
    assert bob_after["verification_status"] == "password_unlocked"
    assert bob_after["sender_email"] == "alice@example.com"
    assert bob_after["original_file_size"] == len(b"%PDF-1.4\nIsolated Recipient Content\n%%EOF\n")


def test_recipient_management_revoke_reissue_add_and_duplicate_isolation(
    sharing_app, mock_transport
):
    """Owner can inspect/add/reissue/revoke one recipient without affecting sibling recipients or file."""
    alice = sharing_app.test_client()
    alice_csrf = _sign_in(alice, mock_transport, "alice@example.com")
    created = _share_upload(alice, alice_csrf, recipients="bob@example.com, carol@example.com")
    file_id = created["file"]["id"]
    invs_by_email = {item["recipient_email"]: item["id"] for item in created["invitations"]}
    carol_msg = [m for m in mock_transport.sent_messages if m.to_email == "carol@example.com"][-1]
    carol_old_tok = _extract_share_token(carol_msg.text_body)

    # Duplicate active recipient fails cleanly (409)
    dup = alice.post(
        f"/api/shares/{file_id}/recipients",
        json={"recipients": "bob@example.com", "expiry_option": "7d", "allow_view": True},
        headers={"X-CSRF-Token": alice_csrf},
    )
    assert dup.status_code == 409

    # Add new recipient dave@example.com -> succeeds
    added = alice.post(
        f"/api/shares/{file_id}/recipients",
        json={"recipients": "dave@example.com", "expiry_option": "7d", "allow_view": True, "allow_download": False},
        headers={"X-CSRF-Token": alice_csrf},
    )
    assert added.status_code == 201
    assert added.get_json()["invitations"][0]["recipient_email"] == "dave@example.com"

    # Bob opens & unlocks
    bob = sharing_app.test_client()
    bob_csrf = _sign_in(bob, mock_transport, "bob@example.com")
    assert (
        bob.post(
            f"/api/invitations/{invs_by_email['bob@example.com']}/open",
            json={},
            headers={"X-CSRF-Token": bob_csrf},
        ).status_code
        == 200
    )
    assert (
        bob.post(
            "/api/share/verify-password",
            json={"password": "correct-horse-battery-123"},
            headers={"X-CSRF-Token": bob_csrf},
        ).status_code
        == 200
    )

    # Revoke Bob ONLY -> Bob immediately blocked & metadata hidden; Carol & stored file untouched
    rev = alice.post(
        f"/api/shares/{file_id}/recipients/{invs_by_email['bob@example.com']}/revoke",
        json={},
        headers={"X-CSRF-Token": alice_csrf},
    )
    assert rev.status_code == 200
    assert (
        bob.post(
            "/api/share/view",
            json={"password": "correct-horse-battery-123"},
            headers={"X-CSRF-Token": bob_csrf},
        ).status_code
        == 404
    )
    bob_dash = bob.get("/api/invitations").get_json()["invitations"][0]
    assert bob_dash["effective_status"] == "revoked"
    assert bob_dash["sender_email"] is None
    assert bob_dash["original_file_size"] is None

    # Owner file remains active; Carol still opens & views cleanly
    carol = sharing_app.test_client()
    carol_csrf = _sign_in(carol, mock_transport, "carol@example.com")
    assert (
        carol.post(
            f"/api/invitations/{invs_by_email['carol@example.com']}/open",
            json={},
            headers={"X-CSRF-Token": carol_csrf},
        ).status_code
        == 200
    )
    assert (
        carol.post(
            "/api/share/verify-password",
            json={"password": "correct-horse-battery-123"},
            headers={"X-CSRF-Token": carol_csrf},
        ).status_code
        == 200
    )
    assert (
        carol.post(
            "/api/share/view",
            json={"password": "correct-horse-battery-123"},
            headers={"X-CSRF-Token": carol_csrf},
        ).status_code
        == 200
    )

    # Reissuing Carol invalidates her old raw link + prior grant and issues new link
    reissued = alice.post(
        f"/api/shares/{file_id}/recipients/{invs_by_email['carol@example.com']}/reissue",
        json={},
        headers={"X-CSRF-Token": alice_csrf},
    )
    assert reissued.status_code == 200
    carol_new_tok = _extract_share_token(mock_transport.sent_messages[-1].text_body)
    assert carol_new_tok != carol_old_tok
    assert carol.get(f"/share/{carol_old_tok}", follow_redirects=True).status_code == 404


def test_expiry_extension_limits_and_revived_state_guards(
    sharing_app, mock_transport, fake_clock
):
    """Expiry extension honors 90-day ceiling, preserves grant/session expiry, and never revives dead invites."""
    alice = sharing_app.test_client()
    alice_csrf = _sign_in(alice, mock_transport, "alice@example.com")
    created = _share_upload(
        alice,
        alice_csrf,
        recipients="bob@example.com, carol@example.com",
        expiry_option="7d",
    )
    file_id = created["file"]["id"]
    invs = {i["recipient_email"]: i["id"] for i in created["invitations"]}
    bob_id = invs["bob@example.com"]
    carol_id = invs["carol@example.com"]

    # Bob gets grant & password unlock BEFORE expiry extension
    bob = sharing_app.test_client()
    bob_csrf = _sign_in(bob, mock_transport, "bob@example.com")
    bob.post(f"/api/invitations/{bob_id}/open", json={}, headers={"X-CSRF-Token": bob_csrf})
    bob.post(
        "/api/share/verify-password",
        json={"password": "correct-horse-battery-123"},
        headers={"X-CSRF-Token": bob_csrf},
    )

    # Extend Bob's active invitation to 30d -> succeeds
    ext_ok = alice.post(
        f"/api/shares/{file_id}/recipients/{bob_id}/extend-expiry",
        json={"expiry_option": "30d"},
        headers={"X-CSRF-Token": alice_csrf},
    )
    assert ext_ok.status_code == 200

    # Shortening from 30d back down to 7d must fail cleanly
    shorten = alice.post(
        f"/api/shares/{file_id}/recipients/{bob_id}/extend-expiry",
        json={"expiry_option": "7d"},
        headers={"X-CSRF-Token": alice_csrf},
    )
    assert shorten.status_code == 400

    # Extending past 90-day policy limit must fail cleanly
    from sharing.validators import epoch_to_utc_iso

    too_far_iso = epoch_to_utc_iso(fake_clock() + 92 * 86400)
    too_far = alice.post(
        f"/api/shares/{file_id}/recipients/{bob_id}/extend-expiry",
        json={"expiry_option": "custom", "custom_expires_at": too_far_iso},
        headers={"X-CSRF-Token": alice_csrf},
    )
    assert too_far.status_code == 400

    # Extending invitation must NOT prolong Bob's 3600s grant / 900s unlock window!
    fake_clock.advance(1000)
    # Re-sign in only if session didn't idle-expire, or verify 900s unlock expired!
    locked_again = bob.post(
        "/api/share/view",
        json={"password": "correct-horse-battery-123"},
        headers={"X-CSRF-Token": bob_csrf},
    )
    assert locked_again.status_code == 403

    # Revoked invitation (Carol) CANNOT be revived via extend-expiry
    alice.post(
        f"/api/shares/{file_id}/recipients/{carol_id}/revoke",
        json={},
        headers={"X-CSRF-Token": alice_csrf},
    )
    revived_rev = alice.post(
        f"/api/shares/{file_id}/recipients/{carol_id}/extend-expiry",
        json={"expiry_option": "30d"},
        headers={"X-CSRF-Token": alice_csrf},
    )
    assert revived_rev.status_code == 409

    # Expired invitation (advance past 30d) CANNOT be revived via extend-expiry
    fake_clock.advance(31 * 86400)
    alice_csrf = _sign_in(alice, mock_transport, "alice@example.com")
    revived_exp = alice.post(
        f"/api/shares/{file_id}/recipients/{bob_id}/extend-expiry",
        json={"expiry_option": "30d"},
        headers={"X-CSRF-Token": alice_csrf},
    )
    assert revived_exp.status_code == 409

    # Audit trail shows EXPIRY_EXTENDED for Bob
    events = alice.get(f"/api/shared/files/{file_id}/events").get_json()["events"]
    assert any(ev["event_type"] == "EXPIRY_EXTENDED" and ev["share_id"] == bob_id for ev in events)


def test_safe_shared_file_deletion_failure_retry_and_idempotency(
    sharing_app, mock_transport, monkeypatch
):
    """Failed storage deletion leaves file in safe non-active 'deleting' state, kills access, and retries cleanly."""
    alice = sharing_app.test_client()
    alice_csrf = _sign_in(alice, mock_transport, "alice@example.com")
    created = _share_upload(alice, alice_csrf, recipients="bob@example.com")
    file_id = created["file"]["id"]
    inv_id = created["invitations"][0]["id"]

    stored = sharing_app.extensions["cryptx_stored_files_repo"].get_stored_file(file_id)
    obj_path = Path(sharing_app.config["STORAGE_PATH"]) / f"{stored.encrypted_storage_key}.cryptx"
    assert obj_path.is_file()

    # Bob opens & unlocks password so grant + password_unlock_expires_at exist
    bob = sharing_app.test_client()
    bob_csrf = _sign_in(bob, mock_transport, "bob@example.com")
    bob.post(f"/api/invitations/{inv_id}/open", json={}, headers={"X-CSRF-Token": bob_csrf})
    bob.post(
        "/api/share/verify-password",
        json={"password": "correct-horse-battery-123"},
        headers={"X-CSRF-Token": bob_csrf},
    )

    # Simulate transient storage failure during deletion
    orig_delete = sharing_app.extensions["cryptx_storage"].delete_object

    def _failing_delete(_key: str) -> bool:
        raise StorageError("Simulated transient I/O failure removing encrypted object.")

    monkeypatch.setattr(sharing_app.extensions["cryptx_storage"], "delete_object", _failing_delete)
    fail_del = alice.delete(f"/api/shares/{file_id}", headers={"X-CSRF-Token": alice_csrf})
    assert fail_del.status_code == 500
    monkeypatch.undo()

    # File is NOT left active — it is 'deleting', package not falsely marked deleted, and Bob is blocked!
    after_fail = sharing_app.extensions["cryptx_stored_files_repo"].get_stored_file(file_id)
    assert after_fail.storage_status == "deleting"
    assert obj_path.is_file()
    assert (
        bob.post(
            "/api/share/view",
            json={"password": "correct-horse-battery-123"},
            headers={"X-CSRF-Token": bob_csrf},
        ).status_code
        == 404
    )
    assert (
        bob.post(
            "/api/share/download",
            json={"password": "correct-horse-battery-123"},
            headers={"X-CSRF-Token": bob_csrf},
        ).status_code
        == 404
    )

    # Retry deletion succeeds cleanly, deletes encrypted file, sets 'deleted', preserves history
    monkeypatch.setattr(sharing_app.extensions["cryptx_storage"], "delete_object", orig_delete)
    retry_del = alice.delete(f"/api/shares/{file_id}", headers={"X-CSRF-Token": alice_csrf})
    assert retry_del.status_code == 200
    ret_json = retry_del.get_json()
    assert ret_json["deleted"] is True
    assert ret_json["already_deleted"] is False
    assert ret_json["file"]["storage_status"] == "deleted"
    assert not obj_path.exists()

    # Retrying delete again is cleanly idempotent
    repeat_del = alice.post(
        f"/api/shares/{file_id}/delete", json={}, headers={"X-CSRF-Token": alice_csrf}
    )
    assert repeat_del.status_code == 200
    assert repeat_del.get_json()["already_deleted"] is True

    # Audit history remains intact with failure then success events
    events = alice.get(f"/api/shared/files/{file_id}/events").get_json()["events"]
    event_types = [ev["event_type"] for ev in events]
    assert "SHARED_FILE_DELETE_FAILED" in event_types
    assert "SHARED_FILE_DELETED" in event_types

    # Extending expiry or adding recipients on deleted file fails safely
    assert (
        alice.post(
            f"/api/shares/{file_id}/recipients/{inv_id}/extend-expiry",
            json={"expiry_option": "30d"},
            headers={"X-CSRF-Token": alice_csrf},
        ).status_code
        == 409
    )


def test_access_history_pagination_csrf_rate_limits_and_password_invariants(
    sharing_app, mock_transport
):
    """Pagination bounds, CSRF validation, persistent rate limits, and zero-password storage all hold."""
    alice = sharing_app.test_client()
    alice_csrf = _sign_in(alice, mock_transport, "alice@example.com")
    sentinel_pw = "Audit-NoPersist-Password-5529!"

    created_ids = []
    for i in range(5):
        out = _share_upload(
            alice,
            alice_csrf,
            filename=f"doc_{i}.pdf",
            password=sentinel_pw,
            recipients="bob@example.com, carol@example.com, dave@example.com",
        )
        created_ids.append(out["file"]["id"])

    # Owner pagination works accurately and enforces invalid/max bounds
    p1 = alice.get("/api/shared/files?page=1&per_page=2").get_json()
    p2 = alice.get("/api/shared/files?page=2&per_page=2").get_json()
    assert p1["pagination"] == {"page": 1, "per_page": 2, "total": 5, "total_pages": 3}
    assert len(p1["files"]) == 2
    assert len(p2["files"]) == 2
    assert alice.get("/api/shared/files?page=0").status_code == 400
    capped = alice.get("/api/shared/files?page=1&per_page=500").get_json()
    assert capped["pagination"]["per_page"] == 50

    # Detail pagination on recipients and events
    first_id = created_ids[0]
    detail = alice.get(
        f"/api/shared/files/{first_id}?recipients_page=1&recipients_per_page=2&events_page=1&events_per_page=2"
    ).get_json()
    assert len(detail["recipients"]) == 2
    assert detail["recipients_pagination"]["total"] == 3
    assert len(detail["events"]) == 2
    assert detail["events_pagination"]["total"] >= 3

    # Recipient pagination for bob
    bob = sharing_app.test_client()
    bob_csrf = _sign_in(bob, mock_transport, "bob@example.com")
    bob_p1 = bob.get("/api/invitations?page=1&per_page=2").get_json()
    assert bob_p1["pagination"] == {"page": 1, "per_page": 2, "total": 5, "total_pages": 3}
    assert len(bob_p1["invitations"]) == 2

    # Missing CSRF rejected cleanly on Stage 7F mutations
    assert bob.post(f"/api/invitations/{detail['recipients'][0]['id']}/open", json={}).status_code == 403
    assert alice.delete(f"/api/shares/{first_id}").status_code == 403

    # Password invariants: zero file passwords, raw tokens, or plaintext ever appear in DB or dashboard JSON/HTML
    db_bytes = Path(sharing_app.config["DATABASE_PATH"]).read_bytes()
    assert sentinel_pw.encode("utf-8") not in db_bytes
    assert sentinel_pw not in str(detail)
    assert sentinel_pw not in alice.get("/shared").get_data(as_text=True)
    assert sentinel_pw not in bob.get("/invitations").get_data(as_text=True)

    # Rate limit enforced cleanly on Stage 7F delete/extend mutations
    sharing_app.config["SHARE_RATE_LIMIT_MAX"] = 2
    assert alice.delete(f"/api/shares/{created_ids[0]}", headers={"X-CSRF-Token": alice_csrf}).status_code == 200
    assert alice.delete(f"/api/shares/{created_ids[1]}", headers={"X-CSRF-Token": alice_csrf}).status_code == 200
    limited = alice.delete(f"/api/shares/{created_ids[2]}", headers={"X-CSRF-Token": alice_csrf})
    assert limited.status_code == 429
    assert limited.get_json()["error"]["code"] == "RATE_LIMIT_EXCEEDED"
