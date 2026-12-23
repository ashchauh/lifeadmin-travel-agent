"""Acceptance tests for Wave 2 M1 (PR #12): Firestore indexes, task leases, user ambiguity, and deletion."""
import copy
import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace as NS

import httpx
import pytest
from fastapi.testclient import TestClient

from app import main
from app.envelope import Outbound
from app.harness import state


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
    def __init__(self, coll_name: str, store: dict[str, dict], filters=None, lim: int | None = None):
        self._coll_name = coll_name
        self._store = store
        self._filters = list(filters or [])
        self._lim = lim

    def where(self, field: str, op: str, val: object):
        return _FakeQuery(self._coll_name, self._store, [*self._filters, (field, op, val)], self._lim)

    def limit(self, n: int):
        return _FakeQuery(self._coll_name, self._store, self._filters, n)

    def _get(self, doc: dict, path: str):
        cur: object = doc
        for p in path.split("."):
            if not isinstance(cur, dict):
                return None
            cur = cur.get(p)
        return cur

    def stream(self):
        out = []
        for doc_id, doc in list(self._store.items()):
            ok = True
            for field, op, val in self._filters:
                v = self._get(doc, field)
                if op == "==" and v != val:
                    ok = False
                    break
                if op == "<=" and (v is None or v > val):  # type: ignore[operator]
                    ok = False
                    break
            if ok:
                out.append(_FakeSnap(self._coll_name, self._store, doc_id))
        if self._lim is not None:
            out = out[: self._lim]
        return out


class _FakeCollection:
    def __init__(self, coll_name: str, store: dict[str, dict]):
        self._coll_name = coll_name
        self._store = store

    def document(self, doc_id: str) -> _FakeDocRef:
        return _FakeDocRef(self._coll_name, self._store, doc_id)

    def where(self, field: str, op: str, val: object) -> _FakeQuery:
        return _FakeQuery(self._coll_name, self._store, [(field, op, val)])

    def add(self, data: dict):
        doc_id = f"del_{len(self._store) + 1}"
        self._store[doc_id] = copy.deepcopy(data)
        return (None, self.document(doc_id))


class _FakeBatch:
    def __init__(self, committed_batches: list[int]):
        self._refs: list[_FakeDocRef] = []
        self._committed_batches = committed_batches

    def delete(self, ref: _FakeDocRef):
        self._refs.append(ref)

    def commit(self):
        self._committed_batches.append(len(self._refs))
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
        self.committed_batches: list[int] = []

    def collection(self, name: str) -> _FakeCollection:
        return _FakeCollection(name, self.collections.setdefault(name, {}))

    def transaction(self) -> _FakeTransaction:
        return _FakeTransaction()

    def batch(self) -> _FakeBatch:
        return _FakeBatch(self.committed_batches)


def test_find_user_by_address_fails_closed_on_duplicates_and_bad_input(monkeypatch):
    fake_db = _FakeDb()
    fake_db.collections["users"] = {
        "u1": {"user_id": "u1", "addresses": {"whatsapp": "+16175550100", "email": "shared@example.com"}},
        "u2": {"user_id": "u2", "addresses": {"email": "shared@example.com"}},
    }
    monkeypatch.setattr(state, "db", lambda: fake_db)

    assert state.find_user_by_address("whatsapp", " +16175550100 ")["user_id"] == "u1"  # type: ignore[index]
    assert state.find_user_by_address("email", "shared@example.com") is None
    assert state.find_user_by_address("email", "nobody@example.com") is None
    assert state.find_user_by_address("", "+16175550100") is None
    assert state.find_user_by_address("bad.channel", "+16175550100") is None
    assert state.find_user_by_address("email", "   ") is None


def test_lease_due_tasks_prevents_double_run_expires_and_releases(monkeypatch):
    now_dt = datetime.now(UTC)
    past = (now_dt - timedelta(minutes=5)).isoformat()
    future = (now_dt + timedelta(minutes=15)).isoformat()
    fake_db = _FakeDb()
    fake_db.collections["tasks"] = {
        "t_watch": {"id": "t_watch", "user_id": "u1", "kind": "watch", "status": "open", "next_run": past},
        "t_call": {"id": "t_call", "user_id": "u1", "kind": "call", "status": "open", "next_run": None},
        "t_future": {"id": "t_future", "user_id": "u1", "kind": "hold", "status": "open", "next_run": future},
    }
    monkeypatch.setattr(state, "db", lambda: fake_db)

    # First tick leases only t_watch; second tick with another owner_token sees active lease and gets [].
    leased_1 = state.lease_due_tasks("tick-a", lease_seconds=300)
    assert [t["id"] for t in leased_1] == ["t_watch"]
    assert fake_db.collections["tasks"]["t_watch"]["lease_owner"] == "tick-a"

    leased_2 = state.lease_due_tasks("tick-b", lease_seconds=300)
    assert leased_2 == []

    # Wrong owner cannot release lease; owning token releases cleanly.
    assert state.release_task_lease("t_watch", "tick-b") is False
    assert fake_db.collections["tasks"]["t_watch"]["lease_owner"] == "tick-a"
    assert state.release_task_lease("t_watch", "tick-a") is True
    assert fake_db.collections["tasks"]["t_watch"]["lease_owner"] is None

    # Expired lease can be reclaimed by tick-b, and bump_task clears lease metadata.
    fake_db.collections["tasks"]["t_watch"]["lease_owner"] = "tick-dead"
    fake_db.collections["tasks"]["t_watch"]["lease_until"] = (now_dt - timedelta(seconds=10)).isoformat()
    reclaimed = state.lease_due_tasks("tick-b", lease_seconds=300)
    assert [t["id"] for t in reclaimed] == ["t_watch"]

    # Monkeypatch Increment locally only for _FakeDb update compatibility and verify bump_task clears lease fields.
    fake_db.collections["tasks"]["t_watch"]["runs"] = 0
    state.bump_task("t_watch", 10)
    assert fake_db.collections["tasks"]["t_watch"]["lease_owner"] is None
    assert fake_db.collections["tasks"]["t_watch"]["lease_until"] is None


def test_delete_user_data_batches_purges_spend_daily_revokes_oauth_and_hashes_audit(monkeypatch):
    fake_db = _FakeDb()
    fake_db.collections["users"] = {
        "u_del": {"user_id": "u_del", "google_oauth": {"refresh_token": "rt_secret_123", "access_token": "at_1"}}
    }
    # Seed 500 memories (>450 batch chunk size) + spend_daily + all other collections + another user's docs.
    mems = fake_db.collections.setdefault("memories", {})
    for i in range(500):
        mems[f"m_{i}"] = {"user_id": "u_del", "text": f"mem {i}"}
    mems["m_other"] = {"user_id": "u_keep", "text": "stay"}
    for coll in ("standing_rules", "approvals", "receipts", "spend_daily", "tasks", "costs", "messages"):
        fake_db.collections[coll] = {
            f"{coll}_1": {"user_id": "u_del"},
            f"{coll}_keep": {"user_id": "u_keep"},
        }
    monkeypatch.setattr(state, "db", lambda: fake_db)

    revoked_tokens: list[str] = []

    def fake_revoke(url, data, timeout):
        assert url == "https://oauth2.googleapis.com/revoke"
        assert timeout == 5.0
        revoked_tokens.append(data["token"])
        return NS(status_code=200)

    monkeypatch.setattr(httpx, "post", fake_revoke)
    removed = state.delete_user_data("u_del")

    assert removed["memories"] == 500
    assert removed["spend_daily"] == 1
    assert revoked_tokens == ["rt_secret_123"]
    assert "u_del" not in fake_db.collections["users"]
    for coll in ("memories", "standing_rules", "approvals", "receipts", "spend_daily", "tasks", "costs", "messages"):
        remaining = [d["user_id"] for d in fake_db.collections[coll].values()]
        assert "u_del" not in remaining and "u_keep" in remaining
    # 500 memories + 7 other collections + 1 users doc = 508 deletes -> >= 2 committed batches (450 + 58).
    assert len(fake_db.committed_batches) >= 2 and sum(fake_db.committed_batches) == 508

    del_docs = list(fake_db.collections["deletions"].values())
    assert len(del_docs) == 1
    assert "user_id" not in del_docs[0]
    assert del_docs[0]["user_id_hash"] == hashlib.sha256(b"u_del").hexdigest()
    assert del_docs[0]["oauth_revoked"] is True

    # Failed OAuth revocation never blocks deletion of Firestore records.
    fake_db2 = _FakeDb()
    fake_db2.collections["users"] = {"u_err": {"user_id": "u_err", "google_oauth": {"access_token": "at_only"}}}
    fake_db2.collections["spend_daily"] = {"sd1": {"user_id": "u_err"}}
    monkeypatch.setattr(state, "db", lambda: fake_db2)
    monkeypatch.setattr(httpx, "post", lambda *_a, **_kw: (_ for _ in ()).throw(httpx.ConnectError("network")))
    removed2 = state.delete_user_data("u_err")
    assert removed2["spend_daily"] == 1
    assert fake_db2.collections["spend_daily"] == {}
    assert list(fake_db2.collections["deletions"].values())[0]["oauth_revoked"] is False


def test_scheduler_tick_runs_leased_tasks_concurrently_and_isolates_failures(monkeypatch):
    fake_db = _FakeDb()
    past = (datetime.now(UTC) - timedelta(minutes=2)).isoformat()
    fake_db.collections["tasks"] = {
        "t1": {"id": "t1", "user_id": "u1", "kind": "watch", "status": "open", "next_run": past},
        "t2": {"id": "t2", "user_id": "u1", "kind": "watch", "status": "open", "next_run": past},
        "t3": {"id": "t3", "user_id": "u1", "kind": "hold", "status": "open", "next_run": past},
    }
    monkeypatch.setattr(state, "db", lambda: fake_db)
    monkeypatch.setenv("INTERNAL_API_KEY", "sched_secret")

    async def fake_run_scheduled(task):
        if task["id"] == "t2":
            raise RuntimeError("transient LLM error")
        return [Outbound(user_id="u1", channel="web", channel_address="u1", text=f"done {task['id']}")]

    delivered: list[str] = []

    async def fake_deliver(outs):
        delivered.extend(o.text for o in outs)

    monkeypatch.setattr(main.core, "run_scheduled", fake_run_scheduled)
    monkeypatch.setattr(main.adapters, "deliver", fake_deliver)

    client = TestClient(main.app)
    resp = client.post("/scheduler/tick", headers={"X-Api-Key": "sched_secret"})
    assert resp.status_code == 200
    assert resp.json() == {"ran": 2, "failed": 1}
    assert set(delivered) == {"done t1", "done t3"}
    # Every leased task's lease is released in finally even when t2 failed.
    for tid in ("t1", "t2", "t3"):
        assert fake_db.collections["tasks"][tid]["lease_owner"] is None
        assert fake_db.collections["tasks"][tid]["lease_until"] is None


def test_firestore_indexes_json_covers_all_compound_queries():
    raw = Path(__file__).resolve().parent.parent / "firestore.indexes.json"
    data = json.loads(raw.read_text(encoding="utf-8"))
    assert isinstance(data.get("indexes"), list)
    indexed = {
        (entry["collectionGroup"], tuple((f["fieldPath"], f["order"]) for f in entry["fields"]))
        for entry in data["indexes"]
    }
    expected = {
        ("memories", (("user_id", "ASCENDING"), ("at", "DESCENDING"))),
        ("approvals", (("user_id", "ASCENDING"), ("status", "ASCENDING"), ("at", "DESCENDING"))),
        ("receipts", (("user_id", "ASCENDING"), ("at", "ASCENDING"))),
        ("receipts", (("kind", "ASCENDING"), ("to", "ASCENDING"), ("at", "DESCENDING"))),
        ("receipts", (("kind", "ASCENDING"), ("status", "ASCENDING"))),
        ("tasks", (("status", "ASCENDING"), ("next_run", "ASCENDING"))),
        ("vendor_threads", (("phone_hash", "ASCENDING"), ("updated_at", "DESCENDING"))),
    }
    assert expected <= indexed
    with pytest.raises(ValueError, match="owner_token"):
        state.lease_due_tasks("   ")
