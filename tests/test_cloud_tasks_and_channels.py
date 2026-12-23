"""Acceptance tests for Wave 2 M2 (PR #13): Cloud Tasks dispatch, hardened Email.parse, vendor_threads, and HTTP pooling."""
import asyncio
import base64
import copy
import hashlib
import hmac
import json
from types import SimpleNamespace as NS

import httpx
import pytest
from fastapi.testclient import TestClient
from google.auth import exceptions as google_auth_exceptions

from app import auth, core, main
from app.channels import adapters
from app.envelope import Inbound, Outbound
from app.harness import state, tasks_queue
from app.tools import messaging


def _twilio_sig(token: str, url: str, items: list[tuple[str, str]]) -> str:
    payload = url + "".join(f"{k}{v}" for k, v in sorted(set(items)))
    return base64.b64encode(hmac.new(token.encode("utf-8"), payload.encode("utf-8"), hashlib.sha1).digest()).decode("ascii")


class _FakeSnap:
    def __init__(self, coll_name: str, store: dict[str, dict], doc_id: str):
        doc = store.get(doc_id)
        self.exists = doc is not None
        self.id = doc_id
        self._doc = copy.deepcopy(doc) if doc is not None else None
        self.reference = _FakeDocRef(coll_name, store, doc_id)

    def to_dict(self):
        return copy.deepcopy(self._doc)


class _FakeDocRef:
    def __init__(self, coll_name: str, store: dict[str, dict], doc_id: str):
        self._coll_name = coll_name
        self._store = store
        self._id = doc_id

    @property
    def reference(self):
        return self

    def set(self, data: dict, merge: bool = False):
        if merge and self._id in self._store:
            self._store[self._id].update(copy.deepcopy(data))
        else:
            self._store[self._id] = copy.deepcopy(data)

    def get(self, transaction=None):
        del transaction
        return _FakeSnap(self._coll_name, self._store, self._id)

    def delete(self):
        self._store.pop(self._id, None)

    def update(self, fields: dict):
        if self._id not in self._store:
            raise KeyError(f"missing {self._coll_name}/{self._id}")
        doc = self._store[self._id]
        for key, value in fields.items():
            parts = key.split(".")
            cur = doc
            for part in parts[:-1]:
                cur = cur.setdefault(part, {})
            cur[parts[-1]] = copy.deepcopy(value)


class _FakeQuery:
    def __init__(self, coll_name: str, store: dict[str, dict], filters=None, order_field: str | None = None, order_desc: bool = False, lim: int | None = None):
        self._coll_name = coll_name
        self._store = store
        self._filters = list(filters or [])
        self._order_field = order_field
        self._order_desc = order_desc
        self._lim = lim

    def where(self, field: str, op: str, val: object):
        assert op == "=="
        return _FakeQuery(self._coll_name, self._store, [*self._filters, (field, op, val)], self._order_field, self._order_desc, self._lim)

    def order_by(self, field: str, direction: str = "ASCENDING"):
        return _FakeQuery(self._coll_name, self._store, self._filters, field, direction == "DESCENDING", self._lim)

    def limit(self, n: int):
        return _FakeQuery(self._coll_name, self._store, self._filters, self._order_field, self._order_desc, n)

    def _get(self, doc: dict, path: str):
        cur: object = doc
        for part in path.split("."):
            if not isinstance(cur, dict):
                return None
            cur = cur.get(part)
        return cur

    def stream(self):
        items: list[tuple[str, dict]] = []
        for doc_id, doc in list(self._store.items()):
            if all(self._get(doc, f) == v for f, _op, v in self._filters):
                items.append((doc_id, doc))
        if self._order_field:
            items.sort(key=lambda kv: str(kv[1].get(self._order_field) or ""), reverse=self._order_desc)
        if self._lim is not None:
            items = items[: self._lim]
        return [_FakeSnap(self._coll_name, self._store, doc_id) for doc_id, _doc in items]


class _FakeCollection:
    def __init__(self, coll_name: str, store: dict[str, dict]):
        self._coll_name = coll_name
        self._store = store

    def document(self, doc_id: str) -> _FakeDocRef:
        return _FakeDocRef(self._coll_name, self._store, doc_id)

    def where(self, field: str, op: str, val: object) -> _FakeQuery:
        return _FakeQuery(self._coll_name, self._store, [(field, op, val)])

    def add(self, data: dict):
        doc_id = f"auto_{len(self._store) + 1}"
        self._store[doc_id] = copy.deepcopy(data)
        return (None, self.document(doc_id))


class _FakeBatch:
    def __init__(self):
        self._refs: list[_FakeDocRef] = []

    def delete(self, ref: _FakeDocRef):
        self._refs.append(ref)

    def commit(self):
        for ref in self._refs:
            ref.delete()
        self._refs.clear()


class _FakeTransaction:
    def __init__(self):
        self._read_only = False
        self._id = None
        self._max_attempts = 1
        self._ops: list[tuple[_FakeDocRef, dict]] = []

    def _begin(self, retry_id=None):
        del retry_id
        self._id = b"tx-1"
        self._ops = []

    def _rollback(self):
        self._ops = []
        self._id = None

    def _commit(self):
        for ref, fields in self._ops:
            ref.update(fields)
        self._ops = []
        self._id = None

    def _clean_up(self):
        self._id = None

    def update(self, ref: _FakeDocRef, fields: dict):
        self._ops.append((ref, fields))


class _FakeDb:
    def __init__(self):
        self.collections: dict[str, dict[str, dict]] = {}

    def collection(self, name: str) -> _FakeCollection:
        return _FakeCollection(name, self.collections.setdefault(name, {}))

    def transaction(self) -> _FakeTransaction:
        return _FakeTransaction()

    def batch(self) -> _FakeBatch:
        return _FakeBatch()


def test_tasks_process_auth_matrix_and_execution(monkeypatch):
    client = TestClient(main.app)
    processed: list[Inbound] = []

    async def fake_process(inb: Inbound):
        processed.append(inb)

    monkeypatch.setattr(main, "_process", fake_process)
    mode: dict[str, object] = {"result": {"email": "tasks@proj.iam.gserviceaccount.com", "email_verified": True, "aud": "https://core.run.app"}}

    def fake_verify(token, request, audience=None, clock_skew_in_seconds=0):
        del token, request, audience
        assert clock_skew_in_seconds == 10
        res = mode["result"]
        if isinstance(res, Exception):
            raise res
        return res

    monkeypatch.setattr(auth.id_token, "verify_oauth2_token", fake_verify)
    valid_body = Inbound(user_id="u1", channel="whatsapp", channel_address="+1555", text="hello").model_dump(mode="json")

    # 1. Fail-closed without config; X-Api-Key is REJECTED by default unless TASKS_ALLOW_INTERNAL_API_KEY=true.
    monkeypatch.setenv("INTERNAL_API_KEY", "secret_key_1")
    assert client.post("/tasks/process", headers={"X-Api-Key": "secret_key_1"}, json=valid_body).status_code == 401

    # 2. Missing TASKS_SA_EMAIL or PUBLIC_BASE_URL -> 401.
    monkeypatch.setenv("TASKS_SA_EMAIL", "tasks@proj.iam.gserviceaccount.com")
    assert client.post("/tasks/process", headers={"Authorization": "Bearer jwt"}, json=valid_body).status_code == 401
    monkeypatch.delenv("TASKS_SA_EMAIL", raising=False)
    monkeypatch.setenv("PUBLIC_BASE_URL", "https://core.run.app/")
    assert client.post("/tasks/process", headers={"Authorization": "Bearer jwt"}, json=valid_body).status_code == 401

    # 3. OIDC failure modes -> 401 / 503.
    monkeypatch.setenv("TASKS_SA_EMAIL", "Tasks@Proj.iam.gserviceaccount.com")
    for bad_res, expected_code in (
        (google_auth_exceptions.TransportError("network"), 503),
        (google_auth_exceptions.GoogleAuthError("sig"), 401),
        (ValueError("expired"), 401),
        ({"email": "other@proj.iam.gserviceaccount.com", "email_verified": True, "aud": "https://core.run.app"}, 401),
        ({"email": "tasks@proj.iam.gserviceaccount.com", "email_verified": False, "aud": "https://core.run.app"}, 401),
        ({"email": "tasks@proj.iam.gserviceaccount.com", "email_verified": True, "aud": "https://wrong.run.app"}, 401),
    ):
        mode["result"] = bad_res
        assert client.post("/tasks/process", headers={"Authorization": "Bearer jwt"}, json=valid_body).status_code == expected_code

    # 4. Valid OIDC + invalid JSON or invalid Inbound schema -> 400.
    mode["result"] = {"email": "tasks@proj.iam.gserviceaccount.com", "email_verified": True, "aud": "https://core.run.app"}
    assert client.post("/tasks/process", headers={"Authorization": "Bearer jwt"}, content=b"[]").status_code == 400
    assert client.post("/tasks/process", headers={"Authorization": "Bearer jwt"}, json={"user_id": "u1"}).status_code == 400

    # 5. Valid OIDC + valid Inbound -> 200 and executes _process.
    r_ok = client.post("/tasks/process", headers={"Authorization": "Bearer jwt"}, json=valid_body)
    assert r_ok.status_code == 200 and r_ok.json() == {"ok": True}
    assert len(processed) == 1 and processed[0].user_id == "u1" and processed[0].text == "hello"

    # 6. TASKS_ALLOW_INTERNAL_API_KEY=true allows X-Api-Key with fail-closed wrong key rejection.
    monkeypatch.setenv("TASKS_ALLOW_INTERNAL_API_KEY", "true")
    assert client.post("/tasks/process", headers={"X-Api-Key": "wrong"}, json=valid_body).status_code == 401
    assert client.post("/tasks/process", headers={"X-Api-Key": "secret_key_1"}, json=valid_body).status_code == 200
    assert len(processed) == 2


def test_webhooks_and_voice_status_enqueue_cloud_tasks_while_api_message_stays_sync(monkeypatch):
    client = TestClient(main.app)
    monkeypatch.setenv("GOOGLE_CLOUD_PROJECT", "proj-1")
    monkeypatch.setenv("CLOUD_TASKS_LOCATION", "us-central1")
    monkeypatch.setenv("CLOUD_TASKS_QUEUE", "lifeadmin-webhook-queue")
    monkeypatch.setenv("TASKS_SA_EMAIL", "tasks@proj-1.iam.gserviceaccount.com")
    monkeypatch.setenv("PUBLIC_BASE_URL", "https://core.example.com")
    monkeypatch.setenv("TWILIO_AUTH_TOKEN", "tw_tok")
    monkeypatch.setenv("IMESSAGE_WEBHOOK_SECRET", "im_tok")
    monkeypatch.setenv("EMAIL_WEBHOOK_TOKEN", "em_tok")

    # K_SERVICE defaults dispatch_mode() to cloud_tasks when ASYNC_DISPATCH_MODE is unset.
    monkeypatch.setenv("K_SERVICE", "lifeadmin-core")
    monkeypatch.delenv("ASYNC_DISPATCH_MODE", raising=False)
    assert tasks_queue.dispatch_mode() == "cloud_tasks"
    monkeypatch.delenv("K_SERVICE", raising=False)
    monkeypatch.setenv("ASYNC_DISPATCH_MODE", "cloud_tasks")

    inline_runs: list[Inbound] = []

    async def fail_inline(inb: Inbound):
        inline_runs.append(inb)

    monkeypatch.setattr(main, "_process", fail_inline)
    monkeypatch.setattr(adapters, "_resolve_user", lambda c, a: "u1")
    monkeypatch.setattr(tasks_queue, "_get_access_token", lambda: "test-access-token")

    fake_db = _FakeDb()
    fake_db.collections["users"] = {
        "u1": {"user_id": "u1", "oidc_sub": "sub_u1", "addresses": {"whatsapp": "+1555"}},
    }
    fake_db.collections["tasks"] = {
        "t_call1": {"id": "t_call1", "user_id": "u1", "kind": "call", "status": "open", "payload": {"call_sid": "CA_CT1"}},
    }
    monkeypatch.setattr(state, "db", lambda: fake_db)

    posted_tasks: list[dict] = []
    post_mode: dict[str, int] = {"status": 200}

    async def fake_transport(request: httpx.Request) -> httpx.Response:
        assert request.method == "POST"
        assert str(request.url) == "https://cloudtasks.googleapis.com/v2/projects/proj-1/locations/us-central1/queues/lifeadmin-webhook-queue/tasks"
        assert request.headers["Authorization"] == "Bearer test-access-token"
        body_json = json.loads(request.content.decode("utf-8"))
        posted_tasks.append(body_json["task"])
        code = post_mode["status"]
        if code == 500:
            return httpx.Response(500, json={"error": "boom"})
        if code == 409:
            return httpx.Response(409, json={"error": "ALREADY_EXISTS"})
        return httpx.Response(200, json={"name": body_json["task"].get("name", "created")})

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(fake_transport))
    monkeypatch.setattr(tasks_queue, "_http_client", lambda: mock_client)

    # 1. WhatsApp webhook -> enqueues Cloud Task (with deterministic external_id task name), does NOT run inline.
    wa_items = [("From", "whatsapp:+1555"), ("Body", "Book flight"), ("MessageSid", "SM_99"), ("NumMedia", "0")]
    wa_sig = _twilio_sig("tw_tok", "https://core.example.com/webhook/whatsapp", wa_items)
    r_wa = client.post("/webhook/whatsapp", headers={"X-Twilio-Signature": wa_sig, "Content-Type": "application/x-www-form-urlencoded"}, content="From=whatsapp%3A%2B1555&Body=Book+flight&MessageSid=SM_99&NumMedia=0")
    assert r_wa.status_code == 200

    # 2. iMessage webhook -> enqueues Cloud Task.
    im_body = b'{"from":"+1555","text":"status?","id":"IM_42"}'
    im_sig = hmac.new(b"im_tok", im_body, hashlib.sha256).hexdigest()
    assert client.post("/webhook/imessage", headers={"X-Signature": im_sig}, content=im_body).status_code == 202

    # 3. Email webhook -> enqueues Cloud Task with sender_verified=False preserved across payload.
    em_auth = base64.b64encode(b"webhook:em_tok").decode("ascii")
    assert client.post("/webhook/email", headers={"Authorization": f"Basic {em_auth}"}, json={"from": "u@example.com", "subject": "Receipt", "text": "Attached", "message_id": "EM_7"}).status_code == 202

    # 4. Voice status -> enqueues Cloud Task with deterministic voice external_id.
    vs_items = [("CallSid", "CA_CT1"), ("CallStatus", "completed"), ("Result", "Slot 3pm")]
    vs_sig = _twilio_sig("tw_tok", "https://core.example.com/voice/status", vs_items)
    r_vs = client.post("/voice/status", headers={"X-Twilio-Signature": vs_sig, "Content-Type": "application/x-www-form-urlencoded"}, content="CallSid=CA_CT1&CallStatus=completed&Result=Slot+3pm")
    assert r_vs.status_code == 200

    assert inline_runs == []
    assert len(posted_tasks) == 4
    channels = []
    for t in posted_tasks:
        hr = t["httpRequest"]
        assert hr["url"] == "https://core.example.com/tasks/process"
        assert hr["oidcToken"] == {"serviceAccountEmail": "tasks@proj-1.iam.gserviceaccount.com", "audience": "https://core.example.com"}
        decoded = Inbound.model_validate_json(base64.b64decode(hr["body"]).decode("utf-8"))
        channels.append(decoded.channel)
        assert "/tasks/inb-" in t["name"]
    assert channels == ["whatsapp", "imessage", "email", "whatsapp"]
    email_inb = Inbound.model_validate_json(base64.b64decode(posted_tasks[2]["httpRequest"]["body"]).decode("utf-8"))
    assert email_inb.sender_verified is False

    # 5. Cloud Tasks 409 duplicate is treated as idempotent success.
    post_mode["status"] = 409
    r_dup = client.post("/webhook/imessage", headers={"X-Signature": im_sig}, content=im_body)
    assert r_dup.status_code == 202

    # 6. Cloud Tasks 500 or path-traversal segment fails closed with HTTP 503.
    post_mode["status"] = 500
    assert client.post("/webhook/imessage", headers={"X-Signature": im_sig}, content=im_body).status_code == 503

    monkeypatch.setenv("CLOUD_TASKS_QUEUE", "../other-queue")
    assert client.post("/webhook/imessage", headers={"X-Signature": im_sig}, content=im_body).status_code == 503
    monkeypatch.setenv("CLOUD_TASKS_QUEUE", "lifeadmin-webhook-queue")

    # 7. POST /api/message stays synchronous even when ASYNC_DISPATCH_MODE=cloud_tasks.
    monkeypatch.setattr(auth, "verify_google_oidc", lambda _a: {"sub": "sub_u1"})
    sync_calls: list[Inbound] = []

    async def fake_handle(inb: Inbound):
        sync_calls.append(inb)
        return [Outbound(user_id=inb.user_id, channel="web", channel_address=inb.user_id, text="sync reply")]

    monkeypatch.setattr(core, "handle", fake_handle)
    r_sync = client.post("/api/message", headers={"Authorization": "Bearer ok"}, json={"text": "hi"})
    assert r_sync.status_code == 200 and r_sync.json()["replies"][0]["text"] == "sync reply"
    assert len(sync_calls) == 1
    asyncio.run(mock_client.aclose())


def test_email_parse_sender_verification_envelope_dkim_spf_and_attachment_bounds(monkeypatch):
    monkeypatch.setattr(adapters, "_resolve_user", lambda c, a: "u1" if a == "sam@trusted.com" else None)

    # 1. Default without EMAIL_VERIFIED_DOMAINS -> sender_verified is False even if SPF/DKIM say pass.
    monkeypatch.delenv("EMAIL_VERIFIED_DOMAINS", raising=False)
    base_payload = {
        "from": "Sam <sam@trusted.com>",
        "subject": "Book hotel",
        "text": "Friday night",
        "SPF": "pass",
        "dkim": "{@trusted.com : pass}",
        "envelope": json.dumps({"from": "sam@trusted.com", "to": ["assistant@example.com"]}),
    }
    inb = adapters.Email.parse(base_payload)
    assert inb is not None and inb.sender_verified is False

    # 2. Configured domain + SPF pass + matching domain DKIM pass + matching envelope + non-Fwd subject -> True.
    monkeypatch.setenv("EMAIL_VERIFIED_DOMAINS", "Trusted.com, other.org")
    inb_ok = adapters.Email.parse(base_payload)
    assert inb_ok is not None and inb_ok.sender_verified is True

    # 3. Attacker DKIM pass for a different domain stays False (no naive substring check).
    bad_dkim = {**base_payload, "dkim": "{@evil.com : pass}"}
    assert adapters.Email.parse(bad_dkim).sender_verified is False  # type: ignore[union-attr]

    # 4. SPF fail, envelope mismatch, or Forwarded subject ("Fwd:" / "Fw:") forces sender_verified=False.
    assert adapters.Email.parse({**base_payload, "SPF": "softfail"}).sender_verified is False  # type: ignore[union-attr]
    assert adapters.Email.parse({**base_payload, "envelope": json.dumps({"from": "spoof@evil.com"})}).sender_verified is False  # type: ignore[union-attr]
    for fwd_subj in ("Fwd: invoice", "  FW: Urgent wire"):
        assert adapters.Email.parse({**base_payload, "subject": fwd_subj}).sender_verified is False  # type: ignore[union-attr]

    # 5. Spoofed multi-address or CRLF From header raises ValueError; SendGrid attachments="0" parses cleanly.
    for bad_from in ("Attacker <a@evil.com>, Sam <sam@trusted.com>", "Sam <sam@trusted.com>\r\nBcc: e@x.com"):
        with pytest.raises(ValueError):
            adapters.Email.parse({"from": bad_from, "text": "hi"})
    inb_sg = adapters.Email.parse({"from": "sam@trusted.com", "subject": "Hi", "text": "Ok", "attachments": "0"})
    assert inb_sg is not None and inb_sg.attachments == [] and inb_sg.sender_verified is False

    # 6. Malformed/missing attachment fields, >10 attachments, and oversized base64 raise ValueError.
    for bad_atts in (
        [{"content": "QUJD"}],
        [{"type": "application/pdf", "content": 123}],
        [{"type": "application/pdf", "content": "QUJD"}] * 11,
        [{"type": "text/plain", "content": "A" * (adapters._MAX_EMAIL_ATTACHMENT_B64_LEN + 1)}],
    ):
        with pytest.raises(ValueError):
            adapters.Email.parse({"from": "sam@trusted.com", "text": "x", "attachments": bad_atts})


def test_send_whatsapp_and_vendor_threads_eviction_resistance_and_deletion(monkeypatch):
    fake_db = _FakeDb()
    fake_db.collections["users"] = {
        "u_alice": {"user_id": "u_alice", "addresses": {"whatsapp": "+16175550001"}},
        "u_bob": {"user_id": "u_bob", "addresses": {"whatsapp": "+16175550002"}},
    }
    monkeypatch.setattr(state, "db", lambda: fake_db)
    monkeypatch.setenv("TWILIO_ACCOUNT_SID", "AC_test")
    monkeypatch.setenv("TWILIO_AUTH_TOKEN", "tw_tok")
    monkeypatch.setenv("TWILIO_WHATSAPP_FROM", "whatsapp:+16175550101")

    sid_counter = {"n": 0}

    def fake_post(url, data, auth, timeout):
        del url, data, auth, timeout
        sid_counter["n"] += 1
        return NS(raise_for_status=lambda: None, json=lambda: {"sid": f"SM_{sid_counter['n']}"})

    monkeypatch.setattr(httpx, "post", fake_post)
    monkeypatch.setattr(httpx, "get", lambda *_a, **_k: NS(status_code=200))

    ctx_alice = NS(state={"user_id": "u_alice"})
    ctx_bob = NS(state={"user_id": "u_bob"})
    vendor_phone = "+19995550123"

    # Alice contacts vendor -> uniquely resolves to Alice.
    messaging.send_whatsapp(vendor_phone, "Quote A?", "Quote", ctx_alice, vendor_tag="roof")  # type: ignore[arg-type]
    assert len(fake_db.collections["receipts"]) == 1
    assert len(fake_db.collections["vendor_threads"]) == 1
    assert adapters._owner_of_vendor_thread(vendor_phone) == "u_alice"

    # Bob sends 25 messages to the same vendor (would evict a limit(20) receipt query):
    # vendor_threads keeps 1 doc per (phone_hash, user_id), so ambiguity still fails closed (None).
    for i in range(25):
        messaging.send_whatsapp(vendor_phone, f"Quote B {i}", "Quote", ctx_bob, vendor_tag="roof")  # type: ignore[arg-type]
    assert len(fake_db.collections["vendor_threads"]) == 2
    assert adapters._owner_of_vendor_thread(vendor_phone) is None

    # Deleting Alice removes Alice's vendor_thread while leaving Bob's intact.
    removed = state.delete_user_data("u_alice")
    assert removed["vendor_threads"] == 1
    assert len(fake_db.collections["vendor_threads"]) == 1
    assert adapters._owner_of_vendor_thread(vendor_phone) == "u_bob"


def test_adapters_reuse_pooled_http_client_per_event_loop(monkeypatch):
    seen_calls: list[str] = []
    created_clients: list[httpx.AsyncClient] = []
    adapters._HTTP_CLIENTS.clear()

    async def handler(request: httpx.Request) -> httpx.Response:
        seen_calls.append(str(request.url))
        return httpx.Response(200, json={"ok": True})

    transport = httpx.MockTransport(handler)
    real_async_client = httpx.AsyncClient

    def spy_client(**kwargs):
        c = real_async_client(transport=transport, **kwargs)
        created_clients.append(c)
        return c

    monkeypatch.setattr(adapters.httpx, "AsyncClient", spy_client)
    monkeypatch.setenv("TWILIO_ACCOUNT_SID", "AC_1")
    monkeypatch.setenv("TWILIO_AUTH_TOKEN", "tok")
    monkeypatch.setenv("TWILIO_WHATSAPP_FROM", "whatsapp:+100")
    monkeypatch.setenv("IMESSAGE_API_URL", "https://imsg.example.com/send")
    monkeypatch.setenv("IMESSAGE_API_KEY", "im_k")
    monkeypatch.setenv("SENDGRID_API_KEY", "sg_k")
    monkeypatch.setenv("ASSISTANT_EMAIL", "bot@example.com")
    monkeypatch.setenv("PUSH_WEBHOOK_URL", "https://push.example.com/hook")

    async def _exercise():
        await adapters.deliver([
            Outbound(user_id="u1", channel="whatsapp", channel_address="+1555", text="w"),
            Outbound(user_id="u1", channel="imessage", channel_address="+1555", text="i"),
            Outbound(user_id="u1", channel="email", channel_address="a@b.com", text="e"),
            Outbound(user_id="u1", channel="web", channel_address="u1", text="p"),
        ])
        assert len(created_clients) == 1
        assert created_clients[0].is_closed is False
        await adapters.close_http_client()
        assert created_clients[0].is_closed is True

    asyncio.run(_exercise())
    assert len(seen_calls) == 4


def test_cloud_tasks_token_refresh_api_key_segment_validation_and_lifespan(monkeypatch):
    # 1. _get_access_token caches ADC credentials, refreshes when invalid, and fails on empty token.
    monkeypatch.setattr(tasks_queue, "_CREDS", None)
    monkeypatch.setattr(tasks_queue, "_TOKEN_REQUEST", None)
    default_calls = 0
    refresh_calls = 0

    class _FakeCreds:
        def __init__(self, tok: str | None = "tok-1"):
            self.valid = False
            self.token = tok

        def refresh(self, req):
            nonlocal refresh_calls
            assert req is not None
            refresh_calls += 1
            self.valid = True

    fake_creds = _FakeCreds()

    def fake_default(scopes=None):
        nonlocal default_calls
        assert scopes == ["https://www.googleapis.com/auth/cloud-platform"]
        default_calls += 1
        return fake_creds, "proj-1"

    monkeypatch.setattr(tasks_queue.google.auth, "default", fake_default)
    assert tasks_queue._get_access_token() == "tok-1"
    assert tasks_queue._get_access_token() == "tok-1"
    assert default_calls == 1 and refresh_calls == 1

    fake_creds.valid = False
    fake_creds.token = "tok-2"
    assert tasks_queue._get_access_token() == "tok-2"
    assert default_calls == 1 and refresh_calls == 2

    fake_creds.valid = False
    fake_creds.token = ""
    with pytest.raises(RuntimeError, match="Failed to obtain Google Cloud access token"):
        tasks_queue._get_access_token()

    # Reset singleton state after test.
    monkeypatch.setattr(tasks_queue, "_CREDS", None)
    monkeypatch.setattr(tasks_queue, "_TOKEN_REQUEST", None)

    # 2. _validate_segment rejects single-dot, traversal, and leading/trailing dots.
    for bad_seg in ("", ".", "..", ".hidden", "trail.", "a/b", "bad..queue"):
        with pytest.raises(ValueError):
            tasks_queue._validate_segment(bad_seg, "CLOUD_TASKS_QUEUE")
    assert tasks_queue._validate_segment("lifeadmin-webhook_queue.v1", "CLOUD_TASKS_QUEUE") == "lifeadmin-webhook_queue.v1"

    # 3. TASKS_INCLUDE_API_KEY=true injects X-Api-Key (or raises ValueError if INTERNAL_API_KEY is unset),
    # and pooled tasks_queue._http_client closes cleanly on close_http_client().
    monkeypatch.setenv("GOOGLE_CLOUD_PROJECT", "proj-1")
    monkeypatch.setenv("CLOUD_TASKS_LOCATION", "us-central1")
    monkeypatch.setenv("CLOUD_TASKS_QUEUE", "lifeadmin-webhook-queue")
    monkeypatch.setenv("TASKS_SA_EMAIL", "tasks@proj-1.iam.gserviceaccount.com")
    monkeypatch.setenv("PUBLIC_BASE_URL", "https://core.example.com")
    monkeypatch.setenv("ASYNC_DISPATCH_MODE", "cloud_tasks")
    monkeypatch.setenv("TASKS_INCLUDE_API_KEY", "true")
    monkeypatch.delenv("INTERNAL_API_KEY", raising=False)
    monkeypatch.setattr(tasks_queue, "_get_access_token", lambda: "test-tok")
    tasks_queue._HTTP_CLIENTS.clear()

    inb = Inbound(user_id="u1", channel="web", channel_address="u1", text="hi")
    with pytest.raises(ValueError, match="INTERNAL_API_KEY"):
        asyncio.run(tasks_queue.enqueue_inbound(inb))

    monkeypatch.setenv("INTERNAL_API_KEY", "key-xyz")
    seen_headers: list[dict] = []
    created_task_clients: list[httpx.AsyncClient] = []
    real_async_client = httpx.AsyncClient

    async def task_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        seen_headers.append(body["task"]["httpRequest"]["headers"])
        return httpx.Response(200, json={"name": "projects/proj-1/locations/us-central1/queues/lifeadmin-webhook-queue/tasks/t1"})

    transport = httpx.MockTransport(task_handler)

    def spy_task_client(**kwargs):
        c = real_async_client(transport=transport, **kwargs)
        created_task_clients.append(c)
        return c

    monkeypatch.setattr(tasks_queue.httpx, "AsyncClient", spy_task_client)

    async def _run_enqueue_and_close():
        await tasks_queue.enqueue_inbound(inb)
        assert len(created_task_clients) == 1 and created_task_clients[0].is_closed is False
        await tasks_queue.close_http_client()
        assert created_task_clients[0].is_closed is True

    asyncio.run(_run_enqueue_and_close())
    assert seen_headers[0]["X-Api-Key"] == "key-xyz"

    # 4. _dispatch catches GoogleAuthError and returns HTTP 503 instead of unhandled 500.
    monkeypatch.setattr(tasks_queue, "_get_access_token", lambda: (_ for _ in ()).throw(google_auth_exceptions.DefaultCredentialsError("no ADC")))
    monkeypatch.setenv("IMESSAGE_WEBHOOK_SECRET", "im_tok")
    monkeypatch.setattr(adapters, "_resolve_user", lambda c, a: "u1")
    im_body = b'{"from":"+1555","text":"ping"}'
    im_sig = hmac.new(b"im_tok", im_body, hashlib.sha256).hexdigest()

    # 5. FastAPI lifespan closes both pools, continuing to tasks_queue even if adapters.close_http_client raises.
    close_order: list[str] = []

    async def failing_adapters_close():
        close_order.append("adapters")
        raise RuntimeError("close error")

    async def ok_tasks_close():
        close_order.append("tasks_queue")

    monkeypatch.setattr(adapters, "close_http_client", failing_adapters_close)
    monkeypatch.setattr(tasks_queue, "close_http_client", ok_tasks_close)
    with pytest.raises(RuntimeError, match="close error"):
        with TestClient(main.app) as client:
            r_err = client.post("/webhook/imessage", headers={"X-Signature": im_sig}, content=im_body)
            assert r_err.status_code == 503
    assert close_order == ["adapters", "tasks_queue"]


def test_email_parse_conflicting_dkim_and_aggregate_attachment_cap(monkeypatch):
    monkeypatch.setattr(adapters, "_resolve_user", lambda c, a: "u1" if a == "sam@trusted.com" else None)
    monkeypatch.setenv("EMAIL_VERIFIED_DOMAINS", "trusted.com")
    base = {
        "from": "Sam <sam@trusted.com>",
        "subject": "Status",
        "text": "ok",
        "SPF": "pass",
        "envelope": json.dumps({"from": "sam@trusted.com"}),
    }

    # Conflicting DKIM verdicts for the sender domain must fail closed (sender_verified=False).
    for conflict_dkim in (
        "{@trusted.com : pass, trusted.com : fail}",
        {"@trusted.com": "pass", "trusted.com": "fail"},
    ):
        parsed = adapters.Email.parse({**base, "dkim": conflict_dkim})
        assert parsed is not None and parsed.sender_verified is False

    # Aggregate attachment base64 size > _MAX_EMAIL_TOTAL_B64_LEN (20 MiB) rejects multi-attachment payload.
    half_plus = "A" * 11_000_000  # Each < _MAX_EMAIL_ATTACHMENT_B64_LEN (~13.98 MB), sum = 22 MB > 20 MB.
    with pytest.raises(ValueError, match="Total email attachment payload exceeds limit"):
        adapters.Email.parse({
            "from": "sam@trusted.com",
            "text": "files",
            "attachments": [
                {"type": "application/pdf", "content": half_plus},
                {"type": "application/pdf", "content": half_plus},
            ],
        })
