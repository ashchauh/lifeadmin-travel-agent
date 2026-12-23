import base64
import hashlib
import hmac
import urllib.parse
from types import SimpleNamespace as NS

import pytest
from fastapi.testclient import TestClient

from app import auth, main
from app.channels import adapters
from app.harness import approvals, state


def _twilio_sig(token: str, url: str, items: list[tuple[str, str]]) -> str:
    payload = url + "".join(f"{k}{v}" for k, v in sorted(set(items)))
    return base64.b64encode(hmac.new(token.encode("utf-8"), payload.encode("utf-8"), hashlib.sha1).digest()).decode("ascii")


def test_whatsapp_user_message(monkeypatch):
    monkeypatch.setattr(adapters, "_resolve_user", lambda c, a: "u1")
    i = adapters.WhatsApp.parse({"From": "whatsapp:+1555", "Body": "hi", "NumMedia": "1", "MediaUrl0": "http://x/1.jpg", "MediaContentType0": "image/jpeg"})
    assert i.user_id == "u1" and i.sender_verified and i.attachments[0].url == "http://x/1.jpg"


def test_whatsapp_vendor_reply_routes_to_owner_unverified(monkeypatch):
    monkeypatch.setattr(adapters, "_resolve_user", lambda c, a: None)
    monkeypatch.setattr(adapters, "_owner_of_vendor_thread", lambda p: "u1")
    i = adapters.WhatsApp.parse({"From": "whatsapp:+91999", "Body": "Price is 400 INR each", "NumMedia": "0"})
    assert i.user_id == "u1" and i.sender_verified is False


def test_email_parse(monkeypatch):
    monkeypatch.setattr(adapters, "_resolve_user", lambda c, a: "u1" if a == "sam@x.com" else None)
    i = adapters.Email.parse({"from": "Sam <Sam@X.com>", "subject": "DMV", "text": "pls handle", "attachments": [{"type": "application/pdf", "content": "QUJD"}]})
    assert i is not None
    assert i.user_id == "u1" and i.text.startswith("DMV") and i.attachments[0].mime_type == "application/pdf"
    assert i.sender_verified is False


def test_adapters_num_media_web_channel_empty_addr_ambiguous_vendor_and_400(monkeypatch):
    # 1. Invalid NumMedia raises ValueError and returns HTTP 400 in main.py.
    for bad_num in ("999", "-1", "abc", True, 1.5):
        with pytest.raises(ValueError):
            adapters.WhatsApp.parse({"From": "whatsapp:+1555", "NumMedia": bad_num})

    monkeypatch.setenv("TWILIO_AUTH_TOKEN", "tw_test_tok")
    monkeypatch.setenv("PUBLIC_BASE_URL", "https://core.example.com")
    client = TestClient(main.app)
    for bad_form_num in ("999", "-1", "abc"):
        form_items = [("From", "whatsapp:+1555"), ("NumMedia", bad_form_num)]
        sig = _twilio_sig("tw_test_tok", "https://core.example.com/webhook/whatsapp", form_items)
        resp = client.post(
            "/webhook/whatsapp",
            headers={
                "X-Twilio-Signature": sig,
                "Content-Type": "application/x-www-form-urlencoded",
            },
            content=urllib.parse.urlencode(form_items),
        )
        assert resp.status_code == 400

    # 2. Invalid Web.parse channel/attachments (including unhashable list/dict and >10 attachments)
    # raise ValueError and return HTTP 400 in main.py.
    for bad_payload in (
        {"channel": "whatsapp", "text": "hi"},
        {"channel": "email", "text": "hi"},
        {"channel": None, "text": "hi"},
        {"channel": ["web"], "text": "hi"},
        {"channel": {}, "text": "hi"},
        {"channel": "web", "attachments": "not-a-list"},
        {"channel": "web", "attachments": [{"mime_type": "image/png", "data_b64": "aGk="}] * 11},
        {"channel": "web", "text": 123},
    ):
        with pytest.raises(ValueError):
            adapters.Web.parse(bad_payload, "u1")

    monkeypatch.setattr(auth, "verify_google_oidc", lambda _a: {"sub": "sub_u1", "aud": "client-1"})
    monkeypatch.setattr(state, "find_user_by_oidc_sub", lambda s: {"user_id": "u1"} if s == "sub_u1" else None)
    for bad_json in (
        {"channel": "whatsapp", "text": "hi"},
        {"channel": ["web"], "text": "hi"},
        {"channel": {}, "text": "hi"},
    ):
        resp_web = client.post("/api/message", headers={"Authorization": "Bearer ok"}, json=bad_json)
        assert resp_web.status_code == 400

    # 3. Empty/whitespace address returns None without calling Firestore or _owner_of_vendor_thread.
    db_called = False
    vendor_called = False

    def fail_find(*_a, **_k):
        nonlocal db_called
        db_called = True
        return {"user_id": "u1"}

    def fail_vendor(*_a, **_k):
        nonlocal vendor_called
        vendor_called = True
        return "u1"

    with monkeypatch.context() as mp:
        mp.setattr(adapters.state, "find_user_by_address", fail_find)
        mp.setattr(adapters, "_owner_of_vendor_thread", fail_vendor)
        assert adapters._resolve_user("email", "   ") is None
        assert adapters.WhatsApp.parse({"From": "whatsapp:   ", "Body": "hi", "NumMedia": "0"}) is None
    assert db_called is False and vendor_called is False

    # 4. _owner_of_vendor_thread queries vendor_threads by phone_hash, handles fallback query and errors fail-closed,
    # and returns None when >1 distinct owners exist.
    thread_rows: list[dict] = []
    fail_order_by = {"fail": False}
    fail_all = {"fail": False}

    class _Query:
        def __init__(self, rows):
            self._rows = list(rows)

        def where(self, field, op, val):
            assert op == "=="
            return _Query([r for r in self._rows if r.get(field) == val])

        def order_by(self, field, direction="ASCENDING"):
            if fail_order_by["fail"]:
                raise RuntimeError("index building")
            return _Query(sorted(self._rows, key=lambda r: str(r.get(field) or ""), reverse=(direction == "DESCENDING")))

        def limit(self, n):
            return _Query(self._rows[:n])

        def stream(self):
            if fail_all["fail"]:
                raise RuntimeError("firestore down")
            return [NS(to_dict=lambda r=r: dict(r)) for r in self._rows]

    class _VendorThreadsDb:
        def collection(self, name):
            assert name == "vendor_threads"
            return _Query(thread_rows)

    monkeypatch.setattr(state, "db", lambda: _VendorThreadsDb())

    ph = state.vendor_phone_hash("+91999")
    thread_rows[:] = [
        {"phone_hash": ph, "phone": "+91999", "user_id": " u1 ", "updated_at": "2026-12-23T10:00:00Z"},
    ]
    assert adapters._owner_of_vendor_thread("+91999") == "u1"

    # Fallback query path (when order_by raises) still resolves single owner safely.
    fail_order_by["fail"] = True
    assert adapters._owner_of_vendor_thread("+91999") == "u1"

    # Ambiguous multi-user thread returns None.
    thread_rows.append({"phone_hash": ph, "phone": "+91999", "user_id": "u2", "updated_at": "2026-12-23T10:10:00Z"})
    assert adapters._owner_of_vendor_thread("+91999") is None

    # Total Firestore failure fails closed to None.
    thread_rows[:] = [{"phone_hash": ph, "phone": "+91999", "user_id": "u1", "updated_at": "2026-12-23T10:00:00Z"}]
    fail_all["fail"] = True
    assert adapters._owner_of_vendor_thread("+91999") is None

    # 5. describe_for_user and _describe_computer_action both render YES <id> / NO <id>.
    normal_with_id = approvals.describe_for_user("send_whatsapp", {"summary": "Text vendor", "recipient": "+91999"}, approval_id="ap42")
    assert "Reply YES ap42 to approve or NO ap42 to skip." in normal_with_id
    normal_no_id = approvals.describe_for_user("send_whatsapp", {"summary": "Text vendor", "recipient": "+91999"})
    assert "Reply YES <id> to approve or NO <id> to skip." in normal_no_id

    comp_with_id = approvals.describe_for_user("click_at", {"x": 10, "y": 20}, approval_id="ap99")
    assert "Reply YES ap99 to continue or NO ap99 to stop here." in comp_with_id
    comp_no_id = approvals.describe_for_user("click_at", {"x": 10, "y": 20})
    assert "Reply YES <id> to continue or NO <id> to stop here." in comp_no_id
