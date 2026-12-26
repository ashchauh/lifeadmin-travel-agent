"""Acceptance tests for Wave 2 M3 (PR #14): argparse admin CLI and hardened non-root containers."""
import copy
import re
import subprocess
import sys
from pathlib import Path

import pytest

from app import admin
from app.harness import state


class _FakeSnap:
    def __init__(self, doc_id: str, data: dict | None):
        self.id = doc_id
        self.exists = data is not None
        self._data = copy.deepcopy(data) if data is not None else None

    def to_dict(self):
        return copy.deepcopy(self._data) if self._data is not None else None


class _FakeDocRef:
    def __init__(self, store: dict[str, dict], doc_id: str):
        self._store = store
        self.id = doc_id

    def get(self, transaction=None):
        del transaction
        return _FakeSnap(self.id, self._store.get(self.id))

    def set(self, data: dict, merge: bool = False):
        if merge and self.id in self._store:
            self._store[self.id].update(copy.deepcopy(data))
        else:
            self._store[self.id] = copy.deepcopy(data)

    def update(self, fields: dict):
        if self.id not in self._store:
            raise KeyError(self.id)
        self._store[self.id].update(copy.deepcopy(fields))

    def delete(self):
        self._store.pop(self.id, None)


class _FakeQuery:
    def __init__(self, store: dict[str, dict], filters=None, lim: int | None = None):
        self._store = store
        self._filters = list(filters or [])
        self._lim = lim

    def where(self, field: str, op: str, val: object):
        assert op == "=="
        return _FakeQuery(self._store, [*self._filters, (field, op, val)], self._lim)

    def limit(self, n: int):
        return _FakeQuery(self._store, self._filters, n)

    def _get(self, doc: dict, path: str):
        cur: object = doc
        for p in path.split("."):
            if not isinstance(cur, dict):
                return None
            cur = cur.get(p)
        return cur

    def stream(self):
        out = []
        for doc_id, doc in self._store.items():
            if all(self._get(doc, f) == v for f, _op, v in self._filters):
                out.append(_FakeSnap(doc_id, doc))
                if self._lim is not None and len(out) >= self._lim:
                    break
        return out


class _FakeCollection:
    def __init__(self, store: dict[str, dict]):
        self._store = store

    def document(self, doc_id: str) -> _FakeDocRef:
        return _FakeDocRef(self._store, doc_id)

    def where(self, field: str, op: str, val: object) -> _FakeQuery:
        return _FakeQuery(self._store, [(field, op, val)])

    def stream(self):
        return [_FakeSnap(doc_id, doc) for doc_id, doc in self._store.items()]


class _FakeDb:
    def __init__(self):
        self.collections: dict[str, dict[str, dict]] = {"users": {}, "receipts": {}, "costs": {}, "config": {}}

    def collection(self, name: str) -> _FakeCollection:
        return _FakeCollection(self.collections.setdefault(name, {}))


def test_admin_cli_help_subprocess():
    repo_root = Path(__file__).resolve().parent.parent
    proc = subprocess.run(
        [sys.executable, "-m", "app.admin", "--help"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    for cmd in ("enroll", "link-oidc", "cap", "pause", "resume", "kill", "unquarantine-profile", "stats"):
        assert cmd in proc.stdout


def test_admin_kill_cap_pause_and_stats_validation(monkeypatch, capsys):
    fake_db = _FakeDb()
    fake_db.collections["users"] = {
        "u1": {"user_id": "u1", "daily_cap": 1500.0, "consented": True, "admin_paused": False},
    }
    fake_db.collections["config"] = {"global": {"kill_switch": False}}
    monkeypatch.setattr(state, "db", lambda: fake_db)

    # 1. Valid kill on / off writes booleans cleanly.
    admin.main(["kill", "on"])
    assert fake_db.collections["config"]["global"]["kill_switch"] is True
    assert "ok" in capsys.readouterr().out

    admin.main(["kill", "off"])
    assert fake_db.collections["config"]["global"]["kill_switch"] is False
    assert "ok" in capsys.readouterr().out

    # 2. Invalid kill arguments fail non-zero BEFORE touching Firestore.
    fake_db.collections["config"]["global"]["kill_switch"] = True
    for bad_kill in (["kill", "ON"], ["kill", "yes"], ["kill"]):
        with pytest.raises(SystemExit) as exc:
            admin.main(bad_kill)
        assert exc.value.code != 0
        assert fake_db.collections["config"]["global"]["kill_switch"] is True
        capsys.readouterr()

    # 3. Valid cap (including 0) updates user; NaN, inf, -1, non-numeric, and missing user fail without writes.
    admin.main(["cap", "u1", "2500"])
    assert fake_db.collections["users"]["u1"]["daily_cap"] == 2500.0
    admin.main(["cap", "u1", "0"])
    assert fake_db.collections["users"]["u1"]["daily_cap"] == 0.0
    capsys.readouterr()

    for bad_cap in (
        ["cap", "u1", "nan"],
        ["cap", "u1", "NaN"],
        ["cap", "u1", "inf"],
        ["cap", "u1", "-inf"],
        ["cap", "u1", "--", "-inf"],
        ["cap", "u1", "-1"],
        ["cap", "u1", "--", "-1"],
        ["cap", "u1", "abc"],
        ["cap", "missing_u", "100"],
    ):
        with pytest.raises(SystemExit) as exc:
            admin.main(bad_cap)
        assert exc.value.code != 0
        assert fake_db.collections["users"]["u1"]["daily_cap"] == 0.0
        assert "missing_u" not in fake_db.collections["users"]
        capsys.readouterr()

    # 4. pause / resume reject missing user and blank user_id.
    for bad_uid in (["pause", "missing_u"], ["resume", "missing_u"], ["pause", "  "]):
        with pytest.raises(SystemExit) as exc:
            admin.main(bad_uid)
        assert exc.value.code == 1
        capsys.readouterr()

    # 5. stats handles partial receipts/cost documents and malformed numbers cleanly without ValueError/KeyError.
    fake_db.collections["receipts"] = {"r1": {"amount": "42.50"}, "r2": {"kind": "flight", "amount": "bad"}}
    fake_db.collections["costs"] = {"c1": {"usd": 0.12}, "c2": {"usd": "nan"}}
    admin.main(["stats"])
    out = capsys.readouterr().out
    assert "users 1 consented 1" in out and "$ moved 42.50" in out and "ok" in out


def test_admin_enroll_validation_normalization_and_duplicate_checks(monkeypatch, capsys):
    fake_db = _FakeDb()
    fake_db.collections["users"] = {
        "u_other": {"user_id": "u_other", "addresses": {"whatsapp": "+16175559999", "email": "taken@example.com"}},
    }
    monkeypatch.setattr(state, "db", lambda: fake_db)

    # 1. Valid enrollment normalizes email lowercase, strips whatsapp: prefix, and validates imessage/sms/web/mobile.
    admin.main(["enroll", "u_new", "Ada Lovelace", "whatsapp=whatsapp:+16175550123", "email=Ada@Example.COM", "sms=+16175550124", "imessage=Ada@iCloud.com", "web=u_new", "mobile=dev_1"])
    u_new = fake_db.collections["users"]["u_new"]
    assert u_new["name"] == "Ada Lovelace"
    assert u_new["addresses"] == {
        "whatsapp": "+16175550123",
        "email": "ada@example.com",
        "sms": "+16175550124",
        "imessage": "ada@icloud.com",
        "web": "u_new",
        "mobile": "dev_1",
    }
    assert "ok" in capsys.readouterr().out

    # 2. Idempotent re-enrollment of the same user with their own address succeeds (and imessage phone).
    admin.main(["enroll", "u_new", "Ada L.", "email=ada@example.com", "imessage=+16175550125"])
    assert fake_db.collections["users"]["u_new"]["name"] == "Ada L."
    capsys.readouterr()

    # 3. Malformed args, dot/dunder/ctrl uids, unsupported channels, bad addresses, duplicate channels, and cross-user duplicates fail without writing.
    before_keys = set(fake_db.collections["users"])
    for bad_enroll in (
        ["enroll", ".", "Name"],
        ["enroll", "..", "Name"],
        ["enroll", "__reserved__", "Name"],
        ["enroll", "u\nbad", "Name"],
        ["enroll", "u_bad", ""],
        ["enroll", "bad/id", "Name"],
        ["enroll", "u_bad", "Name", "missing_equals"],
        ["enroll", "u_bad", "Name", "slack=x"],
        ["enroll", "u_bad", "Name", "whatsapp=abc"],
        ["enroll", "u_bad", "Name", "imessage=not_phone_or_email"],
        ["enroll", "u_bad", "Name", "email=not-an-email"],
        ["enroll", "u_bad", "Name", "email=a@x.com, b@x.com"],
        ["enroll", "u_bad", "Name", "email=a@x.com", "email=b@x.com"],
        ["enroll", "u_bad", "Name", "whatsapp=+16175559999"],
        ["enroll", "u_bad", "Name", "email=TAKEN@example.com"],
    ):
        with pytest.raises(SystemExit) as exc:
            admin.main(bad_enroll)
        assert exc.value.code == 1
        assert set(fake_db.collections["users"]) == before_keys
        capsys.readouterr()


def test_admin_unquarantine_profile(monkeypatch, capsys):
    from worker import browser_worker

    fake_db = _FakeDb()
    uid = "u_qtest"
    doc_id = browser_worker._lease_doc_id(uid)
    leases = fake_db.collections["browser_profile_leases"] = {
        doc_id: {"quarantined": True, "quarantined_by": "worker-1"},
    }
    monkeypatch.setattr(state, "db", lambda: fake_db)

    # 1. Fails without --confirm-writers-stopped and preserves quarantine doc.
    with pytest.raises(SystemExit) as exc:
        admin.main(["unquarantine-profile", uid])
    assert exc.value.code == 1
    assert "confirm-writers-stopped" in capsys.readouterr().err
    assert doc_id in leases

    # 2. Fails when profile doc is missing or is an active non-quarantined lease.
    with pytest.raises(SystemExit) as exc:
        admin.main(["unquarantine-profile", "u_missing", "--confirm-writers-stopped"])
    assert exc.value.code == 1
    assert "not quarantined" in capsys.readouterr().err

    other_id = browser_worker._lease_doc_id("u_active")
    leases[other_id] = {"lease_owner": "worker-2", "lease_until": "2099-01-01T00:00:00+00:00"}
    with pytest.raises(SystemExit) as exc:
        admin.main(["unquarantine-profile", "u_active", "--confirm-writers-stopped"])
    assert exc.value.code == 1
    assert "not quarantined" in capsys.readouterr().err
    assert other_id in leases

    # 3. Fails on invalid user_id.
    for bad_uid in ("", " ", "../escape", "bad/id"):
        with pytest.raises(SystemExit) as exc:
            admin.main(["unquarantine-profile", bad_uid, "--confirm-writers-stopped"])
        assert exc.value.code == 1
        capsys.readouterr()

    # 4. Succeeds and deletes only the quarantined doc when --confirm-writers-stopped is passed.
    admin.main(["unquarantine-profile", uid, "--confirm-writers-stopped"])
    assert "ok" in capsys.readouterr().out
    assert doc_id not in leases
    assert other_id in leases


def test_requirements_exact_pins_and_non_root_dockerfiles():
    repo_root = Path(__file__).resolve().parent.parent
    core_reqs = [
        line.strip()
        for line in (repo_root / "requirements.txt").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    worker_reqs = [
        line.strip()
        for line in (repo_root / "worker" / "requirements.txt").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    assert core_reqs and worker_reqs
    pin_re = re.compile(r"^[A-Za-z0-9._-]+==[0-9][A-Za-z0-9._-]*$")
    for req_line in [*core_reqs, *worker_reqs]:
        assert pin_re.fullmatch(req_line), f"Unpinned dependency: {req_line}"

    pw_lines = [line for line in [*core_reqs, *worker_reqs] if line.startswith("playwright==")]
    assert len(pw_lines) == 2
    for pw in pw_lines:
        ver_parts = tuple(int(p) for p in pw.split("==", 1)[1].split(".")[:2])
        assert ver_parts >= (1, 49)

    core_df = (repo_root / "Dockerfile").read_text(encoding="utf-8")
    worker_df = (repo_root / "worker" / "Dockerfile").read_text(encoding="utf-8")
    assert "useradd --uid 10001" in core_df and "\nUSER app\n" in core_df and "COPY --chown=app:app app ./app" in core_df
    assert "COPY --chown=app:app worker/security.py ./worker/security.py" in core_df
    assert "useradd --uid 10001" in worker_df and "\nUSER app\n" in worker_df and "COPY --chown=app:app browser_worker.py security.py ./" in worker_df
    assert "COPY requirements.txt ." in worker_df and "pip install --no-cache-dir -r requirements.txt" in worker_df
    assert worker_df.index("ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright") < worker_df.index("playwright install --with-deps chromium")
    assert "chmod -R a+rX /ms-playwright" in worker_df
    assert "chown 10001:10001 /mnt/profiles /tmp/profile-work" in worker_df
    assert "PROFILE_STAGE_DIR=/tmp/profile-work" in worker_df
