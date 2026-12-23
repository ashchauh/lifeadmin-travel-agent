"""Acceptance tests for PR 6: gated standing rules, transactional spend caps, and full approval UX."""
import asyncio
import copy
import importlib
import json
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from types import SimpleNamespace as NS

import pytest
from google.api_core.exceptions import FailedPrecondition

from app.agents import shared
from app.harness import approvals, state
from app.harness.approvals import (
    ApprovalBlocked,
    _matches_standing_rule,
    describe_for_user,
    gated,
    gated_tool,
)
from app.tools import memory_tools


class _FakeSnap:
    def __init__(self, doc: dict | None):
        self.exists = doc is not None
        self._doc = copy.deepcopy(doc) if doc is not None else None

    def to_dict(self):
        return copy.deepcopy(self._doc)


class _FakeDocRef:
    def __init__(self, store: dict[str, dict], doc_id: str):
        self._store = store
        self._id = doc_id

    def set(self, data: dict, merge: bool = False):
        # Ensure everything persisted to Firestore is JSON/Firestore-safe (no Decimal objects)
        json.dumps(data)
        if merge and self._id in self._store:
            self._store[self._id].update(copy.deepcopy(data))
        else:
            self._store[self._id] = copy.deepcopy(data)

    def get(self, transaction=None):
        del transaction
        return _FakeSnap(self._store.get(self._id))

    def update(self, fields: dict):
        json.dumps(fields)
        if self._id not in self._store:
            raise KeyError(f"missing doc {self._id}")
        doc = self._store[self._id]
        for key, value in fields.items():
            parts = key.split(".")
            cur = doc
            for part in parts[:-1]:
                cur = cur.setdefault(part, {})
            cur[parts[-1]] = copy.deepcopy(value)


class _FakeQuery:
    def __init__(self, store: dict[str, dict], filters: list[tuple[str, str, object]] | None = None, fail_exc=None):
        self._store = store
        self._filters = list(filters or [])
        self._fail_exc = fail_exc

    def where(self, field: str, op: str, value):
        return _FakeQuery(self._store, [*self._filters, (field, op, value)], fail_exc=self._fail_exc)

    def stream(self):
        if self._fail_exc is not None and len(self._filters) >= 2:
            raise self._fail_exc
        out = []
        for doc in self._store.values():
            ok = True
            for field, op, val in self._filters:
                cur = doc.get(field)
                if op == "==":
                    ok = cur == val
                elif op == ">=":
                    ok = (cur or "") >= val
                if not ok:
                    break
            if ok:
                out.append(_FakeSnap(doc))
        return out


class _FakeCollection:
    def __init__(self, store: dict[str, dict], fail_exc=None):
        self._store = store
        self._fail_exc = fail_exc

    def document(self, doc_id: str) -> _FakeDocRef:
        return _FakeDocRef(self._store, doc_id)

    def where(self, field: str, op: str, value):
        return _FakeQuery(self._store, [(field, op, value)], fail_exc=self._fail_exc)


class _FakeTransaction:
    def __init__(self):
        self._read_only = False
        self._id = None
        self._max_attempts = 1
        self._ops: list[tuple[str, _FakeDocRef, dict]] = []

    def _begin(self, retry_id=None):
        del retry_id
        self._id = b"tx-1"
        self._ops = []

    def _rollback(self):
        self._ops = []
        self._id = None

    def _commit(self):
        for kind, ref, fields in self._ops:
            if kind == "set":
                ref.set(fields)
            else:
                ref.update(fields)
        self._ops = []
        self._id = None

    def _clean_up(self):
        self._id = None

    def set(self, ref: _FakeDocRef, data: dict):
        self._ops.append(("set", ref, data))

    def update(self, ref: _FakeDocRef, fields: dict):
        self._ops.append(("update", ref, fields))


class _FakeFirestore:
    def __init__(self, receipts_fail_exc=None):
        self.collections: dict[str, dict[str, dict]] = {}
        self.receipts_fail_exc = receipts_fail_exc

    def collection(self, name: str) -> _FakeCollection:
        fail_exc = self.receipts_fail_exc if name == "receipts" else None
        return _FakeCollection(self.collections.setdefault(name, {}), fail_exc=fail_exc)

    def transaction(self) -> _FakeTransaction:
        return _FakeTransaction()


def ctx(uid: str = "u1", **st):
    return NS(state={"user_id": uid, **st})


@pytest.fixture
def fake(monkeypatch):
    f = NS(
        cfg={"kill_switch": False},
        user={"daily_cap": 500.0, "paused": False, "admin_paused": False},
        spent=Decimal(0),
        rules=[],
    )
    monkeypatch.setattr(approvals.state, "config", lambda: f.cfg)
    monkeypatch.setattr(approvals.state, "get_user", lambda _u: f.user)
    monkeypatch.setattr(approvals.state, "get_daily_spend_usd", lambda _u: f.spent)
    monkeypatch.setattr(approvals.state, "standing_rules", lambda _u: list(f.rules))
    return f


def test_money_requires_confirmation_by_default(fake):
    del fake
    assert gated("pay", action_label="pay_toll")(ctx(), amount=40, summary="toll") is True


def test_standing_rule_skips_confirmation(fake):
    fake.rules = [{"action": "pay_toll", "max_amount": 50}]
    assert gated("pay", action_label="pay_toll")(ctx(), amount=40, summary="toll") is False


def test_standing_rule_respects_cap(fake):
    fake.rules = [{"action": "pay_toll", "max_amount": 50}]
    assert gated("pay", action_label="pay_toll")(ctx(), amount=90, summary="toll") is True


def test_credentials_never_covered_by_rule(fake):
    fake.rules = [{"action": "login", "max_amount": None}]
    assert gated("login", action_label="login")(ctx()) is True


def test_kill_switch_blocks(fake):
    fake.cfg["kill_switch"] = True
    with pytest.raises(ApprovalBlocked):
        gated("pay", action_label="pay_toll")(ctx(), amount=1, summary="x")


def test_daily_cap_blocks(fake):
    fake.spent = Decimal(480)
    with pytest.raises(ApprovalBlocked, match="daily limit"):
        gated("book", action_label="book_flight")(ctx(), total="30.00", summary="x")


def test_gated_rejects_unknown_kind_with_value_error():
    with pytest.raises(ValueError, match="unknown gated kind"):
        gated("unknown_kind")


def test_gated_tool_actions_matches_shared_registry_and_set_standing_rule_gated(monkeypatch, fake):
    all_gated = {}
    for tool in shared.SEND_AS_USER + shared.BROWSER_ACT + shared.TRAVEL_TOOLS:
        kind = getattr(tool.func, "_lifeadmin_kind", None)
        if kind is not None:
            all_gated[tool.name] = kind
    assert dict(approvals.GATED_TOOL_ACTIONS) == all_gated
    for non_gated in ("handoff_script", "set_standing_rule", "search_flights", "search_hotels", "get_hotel_rates"):
        assert non_gated not in approvals.GATED_TOOL_ACTIONS

    set_rule_tool = next(t for t in shared.MEMORY_TOOLS if t.name == "set_standing_rule")
    assert any(t.name == "cancel_standing_rule" for t in shared.MEMORY_TOOLS)

    # Even if user has standing rules matching set_standing_rule or pay, set_standing_rule always requires confirmation
    fake.rules = [
        {"action": "set_standing_rule", "max_amount": 1000},
        {"action": "pay", "max_amount": 1000},
    ]
    tc = ctx()
    assert asyncio.run(set_rule_tool.check_require_confirmation({}, tc)) is True  # type: ignore[arg-type]

    # Kill switch blocks set_standing_rule confirmation, EXCEPT when tracker.declining is set
    fake.cfg["kill_switch"] = True
    with pytest.raises(ApprovalBlocked):
        asyncio.run(set_rule_tool.check_require_confirmation({}, tc))  # type: ignore[arg-type]
    with approvals.turn_tracker_scope() as tr_dec:
        tr_dec.declining.set()
        assert asyncio.run(set_rule_tool.check_require_confirmation({}, tc)) is True  # type: ignore[arg-type]
        # Executing the wrapped set_standing_rule under declining blocks without setting started
        with pytest.raises(ApprovalBlocked, match="declined"):
            set_rule_tool.func(tc, "book_flight", "always", max_amount=100)
        assert not tr_dec.started.is_set()

    # Executing wrapped set_standing_rule under kill_switch blocks without setting started
    with approvals.turn_tracker_scope() as tr_kill:
        with pytest.raises(ApprovalBlocked, match="paused"):
            set_rule_tool.func(tc, "book_flight", "always", max_amount=100)
        assert not tr_kill.started.is_set()

    # Executing wrapped set_standing_rule when policy allows marks started and saves rule
    fake.cfg["kill_switch"] = False
    fake_db = _FakeFirestore()
    monkeypatch.setattr(state, "db", lambda: fake_db)
    with approvals.turn_tracker_scope() as tr_ok:
        res = set_rule_tool.func(tc, "book_flight", "BOS-JFK", max_amount=150)
        assert "rule_id" in res
        assert tr_ok.started.is_set()

    # Async track_side_effect coverage: sets started on success, blocks on kill_switch/declining without started
    async def async_rule_op(tool_context: object) -> dict:
        del tool_context
        return {"ok": True}

    wrapped_async = approvals.track_side_effect(async_rule_op)
    with approvals.turn_tracker_scope() as tr_a:
        assert asyncio.run(wrapped_async(tool_context=tc)) == {"ok": True}
        assert tr_a.started.is_set()
    with approvals.turn_tracker_scope() as tr_a_dec:
        tr_a_dec.declining.set()
        with pytest.raises(ApprovalBlocked, match="declined"):
            asyncio.run(wrapped_async(tool_context=tc))
        assert not tr_a_dec.started.is_set()
    fake.cfg["kill_switch"] = True
    with approvals.turn_tracker_scope() as tr_a_kill:
        with pytest.raises(ApprovalBlocked, match="paused"):
            asyncio.run(wrapped_async(tool_context=tc))
        assert not tr_a_kill.started.is_set()


def test_set_standing_rule_rejects_wildcards_and_zero_for_money(monkeypatch):
    # Verify memory_tools imports cleanly without shared.py circular dependency
    reloaded = importlib.reload(memory_tools)
    fake_db = _FakeFirestore()
    monkeypatch.setattr(state, "db", lambda: fake_db)
    tc = ctx("u_rule")

    # Accepts valid gated money tool with positive max_amount
    ok = reloaded.set_standing_rule(tc, "book_flight", "when price < 200", max_amount=200)  # type: ignore[arg-type]
    assert "rule_id" in ok
    assert "not code-enforced" in ok["message_to_user"].lower()

    # Rejects wildcards and unknown tools
    for bad_action in ("pay", "book", "send_as_user", "unknown_tool", "set_standing_rule"):
        res = reloaded.set_standing_rule(tc, bad_action, "always", max_amount=50)  # type: ignore[arg-type]
        assert "error" in res

    # Rejects 0, negative, NaN, inf, bool, or None for money tools
    for bad_cap in (0, -10, float("nan"), float("inf"), True, None):
        assert "error" in reloaded.set_standing_rule(tc, "book_flight", "always", max_amount=bad_cap)  # type: ignore[arg-type]
        assert "error" in reloaded.set_standing_rule(tc, "pay_on_site", "always", max_amount=bad_cap)  # type: ignore[arg-type]

    # Preserves 0.0 (not None) for non-money tool send_whatsapp
    wa = reloaded.set_standing_rule(tc, "send_whatsapp", "weekly check-in", max_amount=0)  # type: ignore[arg-type]
    assert "rule_id" in wa
    stored = fake_db.collections["standing_rules"][wa["rule_id"]]
    assert stored["max_amount"] == 0.0
    assert stored["max_amount"] is not None


def test_cancel_standing_rule_checks_ownership(monkeypatch):
    fake_db = _FakeFirestore()
    monkeypatch.setattr(state, "db", lambda: fake_db)
    monkeypatch.setattr(state, "config", lambda: {"kill_switch": False})
    monkeypatch.setattr(state, "get_user", lambda _u: {"daily_cap": 500.0, "paused": False, "admin_paused": False})

    tc_a = ctx("u_a")
    tc_b = ctx("u_b")
    created = memory_tools.set_standing_rule(tc_a, "book_flight", "BOS-JFK", max_amount=250)  # type: ignore[arg-type]
    rid = created["rule_id"]
    assert gated("book", action_label="book_flight")(tc_a, total="200", summary="flight") is False

    # User B cannot cancel User A's rule
    err = memory_tools.cancel_standing_rule(tc_b, rid)  # type: ignore[arg-type]
    assert "error" in err
    assert fake_db.collections["standing_rules"][rid]["active"] is True

    # User A cancels their own rule -> subsequent check requires confirmation again
    done = memory_tools.cancel_standing_rule(tc_a, rid)  # type: ignore[arg-type]
    assert done["cancelled"] == rid
    assert fake_db.collections["standing_rules"][rid]["active"] is False
    assert gated("book", action_label="book_flight")(tc_a, total="200", summary="flight") is True


def test_action_label_matches_through_real_function_tool(fake):
    def dummy_pay(amount: float, summary: str, tool_context: object) -> dict:
        del amount, summary, tool_context
        return {"paid": True}

    fake.rules = [{"action": "pay_toll", "max_amount": 50}]
    tc = ctx()

    t_labeled = gated_tool(dummy_pay, "pay", action_label="pay_toll")
    assert asyncio.run(t_labeled.check_require_confirmation({"amount": 40, "summary": "toll"}, tc)) is False  # type: ignore[arg-type]
    assert asyncio.run(t_labeled.check_require_confirmation({"amount": 60, "summary": "toll"}, tc)) is True  # type: ignore[arg-type]

    # Exact action label only: book_flight rule does not match pay_toll, and kind wildcard "pay" does not match
    fake.rules = [{"action": "book_flight", "max_amount": 500}, {"action": "pay", "max_amount": 500}]
    assert asyncio.run(t_labeled.check_require_confirmation({"amount": 40, "summary": "toll"}, tc)) is True  # type: ignore[arg-type]

    # 2-arg gated_tool defaults action_label to func.__name__ ("dummy_pay")
    fake.rules = [{"action": "dummy_pay", "max_amount": 50}]
    t_default = gated_tool(dummy_pay, "pay")
    assert asyncio.run(t_default.check_require_confirmation({"amount": 40, "summary": "toll"}, tc)) is False  # type: ignore[arg-type]
    assert _matches_standing_rule([{"action": "book"}], "book", {}) is False
    assert _matches_standing_rule([{"action": "book_flight", "max_amount": None}], "book", {"total": 10}, action_label="book_flight") is False
    assert _matches_standing_rule([{"action": "book_flight", "max_amount": 0}], "book", {"total": 0}, action_label="book_flight") is False


def test_spend_cap_fails_closed_on_error_nan_negative_conflict_and_fx(monkeypatch):
    user_doc = {"daily_cap": 1500.0, "paused": False, "admin_paused": False}
    monkeypatch.setattr(state, "config", lambda: {"kill_switch": False})
    monkeypatch.setattr(state, "get_user", lambda _u: user_doc)
    monkeypatch.setattr(state, "standing_rules", lambda _u: [])

    # 1. spent_today falls back ONLY on FailedPrecondition; non-FailedPrecondition raises and blocks
    fake_db_fp = _FakeFirestore(receipts_fail_exc=FailedPrecondition("index building"))
    fake_db_fp.collections["receipts"] = {
        "r1": {"user_id": "u1", "amount": 120.0, "at": state.now()},
    }
    monkeypatch.setattr(state, "db", lambda: fake_db_fp)
    assert state.spent_today("u1") == 120.0
    assert state.get_daily_spend_usd("u1") == Decimal("120.0")

    fake_db_err = _FakeFirestore(receipts_fail_exc=RuntimeError("firestore down"))
    monkeypatch.setattr(state, "db", lambda: fake_db_err)
    with pytest.raises(RuntimeError):
        state.spent_today("u1")
    with pytest.raises(ApprovalBlocked, match="daily spend"):
        gated("pay", action_label="pay_on_site")(ctx(), amount=10, summary="x")

    # 1b. Negative persisted or legacy receipt amounts fail closed in state._parse_usd and gated()
    fake_db_neg = _FakeFirestore()
    fake_db_neg.collections["receipts"] = {"r_neg": {"user_id": "u1", "amount": -50.0, "at": state.now()}}
    monkeypatch.setattr(state, "db", lambda: fake_db_neg)
    with pytest.raises(ValueError, match="Out-of-range"):
        state.get_daily_spend_usd("u1")
    with pytest.raises(ApprovalBlocked, match="daily spend"):
        gated("pay", action_label="pay_on_site")(ctx(), amount=10, summary="x")

    # Restore clean daily spend for remaining validation checks
    monkeypatch.setattr(state, "get_daily_spend_usd", lambda _u: Decimal(0))

    # 2. NaN, inf, negative, extreme exponent/magnitude, missing amount/total, conflicting amount+total, and missing daily_cap fail closed
    for bad_amt in (
        float("nan"),
        float("inf"),
        -100,
        "-10",
        "not-a-num",
        True,
        "0e-50000000",
        "1e-999999",
        "1e999999",
    ):
        with pytest.raises(ApprovalBlocked):
            gated("pay", action_label="pay_on_site")(ctx(), amount=bad_amt, summary="x")

    # Omitted or None spend amount on MONEY_KINDS fails closed (never defaults to $0)
    with pytest.raises(ApprovalBlocked, match="Missing spend amount"):
        gated("pay", action_label="pay_on_site")(ctx(), summary="x")
    with pytest.raises(ApprovalBlocked, match="Missing spend amount"):
        gated("book", action_label="book_flight")(ctx(), total=None, summary="x")

    with pytest.raises(ApprovalBlocked, match="Conflicting"):
        gated("pay", action_label="pay_on_site")(ctx(), amount=1, total=500, summary="x")

    user_doc["daily_cap"] = None  # type: ignore[assignment]
    with pytest.raises(ApprovalBlocked, match="Daily spend limit"):
        gated("pay", action_label="pay_on_site")(ctx(), amount=10, summary="x")
    user_doc["daily_cap"] = 1500.0

    # 3. Non-USD currency fails closed without FX_RATES_TO_USD, handles overflow safely, and enforces Decimal conversion
    monkeypatch.delenv("FX_RATES_TO_USD", raising=False)
    with pytest.raises(ApprovalBlocked, match="FX_RATES_TO_USD"):
        gated("book", action_label="book_flight")(ctx(), total="100", currency="KWD", summary="flight")

    monkeypatch.setenv("FX_RATES_TO_USD", json.dumps({"KWD": "3.25"}))
    with pytest.raises(ApprovalBlocked):
        gated("book", action_label="book_flight")(ctx(), total="1e999999", currency="KWD", summary="flight")
    with pytest.raises(ApprovalBlocked, match="daily limit"):
        gated("book", action_label="book_flight")(ctx(), total="500", currency="KWD", summary="flight")
    assert gated("book", action_label="book_flight")(ctx(), total="100", currency="KWD", summary="flight") is True

    # state._format_usd rejects extreme exponents without allocating huge strings
    with pytest.raises(ValueError, match="Excessive"):
        state._format_usd(Decimal("0e-50000000"))
    with pytest.raises(ValueError, match="Excessive"):
        state._format_usd(Decimal("1e-999999"))

    # utc_day converts timezone-aware non-UTC datetimes to UTC
    est_dt = datetime(2026, 12, 23, 23, 0, tzinfo=timezone(timedelta(hours=-5)))
    assert state.utc_day(est_dt) == "2026-12-24"


def test_single_doc_spend_daily_reservation_release_commit_and_expiry_race(monkeypatch):
    fake_db = _FakeFirestore()
    monkeypatch.setattr(state, "db", lambda: fake_db)
    monkeypatch.setattr(approvals.state, "config", lambda: {"kill_switch": False})
    monkeypatch.setattr(approvals.state, "get_user", lambda _u: {"daily_cap": 100.0, "paused": False, "admin_paused": False})
    monkeypatch.setattr(approvals.state, "standing_rules", lambda _u: [])

    day = "2026-12-23"
    # Two $80 reservations against $100 cap: only first succeeds; all persisted values are strings (JSON-safe)
    assert state.reserve_spend("u1", Decimal(80), Decimal(100), "r1", day=day) is True
    assert state.reserve_spend("u1", Decimal(80), Decimal(100), "r2", day=day) is False
    doc = fake_db.collections["spend_daily"][f"u1_{day}"]
    assert isinstance(doc["committed_usd"], str) and isinstance(doc["reserved_usd"], str)
    assert isinstance(doc["reservations"]["r1"]["amount_usd"], str)

    # Release restores headroom
    assert state.release_spend("u1", "r1", day=day) is True
    assert fake_db.collections["spend_daily"][f"u1_{day}"]["reserved_usd"] == "0"

    # Expired reservation is reclaimed; late release is a no-op; late commit adds committed_usd without negative reserved
    assert state.reserve_spend("u1", Decimal(60), Decimal(100), "r_exp", ttl_seconds=-1, day=day) is True
    assert state.reserve_spend("u1", Decimal(70), Decimal(100), "r_new", day=day) is True
    doc = fake_db.collections["spend_daily"][f"u1_{day}"]
    assert doc["reservations"]["r_exp"]["status"] == "expired"
    assert doc["reserved_usd"] == "70"
    assert state.release_spend("u1", "r_exp", day=day) is False
    assert fake_db.collections["spend_daily"][f"u1_{day}"]["reserved_usd"] == "70"
    assert state.commit_spend("u1", "r_exp", day=day) is True
    doc = fake_db.collections["spend_daily"][f"u1_{day}"]
    assert doc["committed_usd"] == "60"
    assert doc["reserved_usd"] == "70"
    # Release active r_new to start tool-wrapper tests cleanly
    assert state.release_spend("u1", "r_new", day=day) is True

    # Legacy receipts seed-before-write when spend_daily doc is absent
    fake_db.collections["receipts"] = {
        "r_legacy": {"user_id": "u_seed", "amount": 70.0, "at": state.now()},
    }
    assert state.reserve_spend("u_seed", Decimal(40), Decimal(100), "rs1", day=day) is False
    assert state.reserve_spend("u_seed", Decimal(30), Decimal(100), "rs2", day=day) is True
    seed_doc = fake_db.collections["spend_daily"][f"u_seed_{day}"]
    assert seed_doc["committed_usd"] == "70"
    assert seed_doc["reserved_usd"] == "30"

    # Wrapper tests: exception releases, non-charged dicts release, charged failures & pending_reconciliation stay committed
    fake_db.collections["spend_daily"].clear()
    tc = ctx("u_wrap")

    def _make_tool(behavior):
        def pay_action(amount: float, currency: str, summary: str, tool_context: object) -> dict:
            del amount, currency, summary, tool_context
            if isinstance(behavior, Exception):
                raise behavior
            return behavior

        return gated_tool(pay_action, "pay", action_label="pay_action")

    # Wrapper declining guard blocks without calling func or setting tracker.started
    t_dec = _make_tool({"paid": True})
    with approvals.turn_tracker_scope() as tr_dec:
        tr_dec.declining.set()
        with pytest.raises(ApprovalBlocked, match="declined"):
            t_dec.func(amount=10, currency="USD", summary="x", tool_context=tc)
        assert not tr_dec.started.is_set()

    # Over-cap or failing reserve_spend does NOT mark tracker.started
    with approvals.turn_tracker_scope() as tr_cap:
        with pytest.raises(ApprovalBlocked, match="daily limit"):
            t_dec.func(amount=150, currency="USD", summary="x", tool_context=tc)
        assert not tr_cap.started.is_set()
    orig_reserve = state.reserve_spend
    monkeypatch.setattr(state, "reserve_spend", lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("tx fail")))
    with approvals.turn_tracker_scope() as tr_err:
        with pytest.raises(ApprovalBlocked, match="reserve daily spend"):
            t_dec.func(amount=10, currency="USD", summary="x", tool_context=tc)
        assert not tr_err.started.is_set()
    monkeypatch.setattr(state, "reserve_spend", orig_reserve)

    # UTC-day pinning across midnight rollover during tool execution
    current_day = {"val": "2026-12-23"}
    monkeypatch.setattr(state, "utc_day", lambda _dt=None: current_day["val"])

    def _rollover_pay(amount: float, currency: str, summary: str, tool_context: object) -> dict:
        del amount, currency, summary, tool_context
        current_day["val"] = "2026-12-24"
        return {"paid": True}

    t_roll = gated_tool(_rollover_pay, "pay", action_label="rollover_pay")
    t_roll.func(amount=25, currency="USD", summary="x", tool_context=ctx("u_roll"))
    roll_doc = fake_db.collections["spend_daily"]["u_roll_2026-12-23"]
    assert roll_doc["committed_usd"] == "25" and roll_doc["reserved_usd"] == "0"
    assert "u_roll_2026-12-24" not in fake_db.collections["spend_daily"]
    monkeypatch.setattr(state, "utc_day", lambda _dt=None: day)

    # Exception releases reservation
    t_exc = _make_tool(RuntimeError("gateway timeout"))
    with pytest.raises(RuntimeError):
        t_exc.func(amount=80, currency="USD", summary="x", tool_context=tc)
    assert state.get_daily_spend_usd("u_wrap", day=day) == Decimal(0)

    # Non-charged return dicts release
    for non_charged in (
        {"simulation_mode": True, "status": "confirmed"},
        {"outcome": "needs_human", "reason": "disabled"},
        {"status": "unsupported", "error": "not implemented"},
        {"status": "error", "error": "bad offer"},
        {"status": "failed", "refunded": True, "payment_intent": "pi_1", "error": "refunded"},
    ):
        t_nc = _make_tool(non_charged)
        t_nc.func(amount=80, currency="USD", summary="x", tool_context=tc)
        assert state.get_daily_spend_usd("u_wrap", day=day) == Decimal(0), f"Failed to release for {non_charged}"

    # status="failed" with refunded=False + payment_intent AND status="pending_reconciliation" stay committed
    t_unrefunded = _make_tool({"status": "failed", "refunded": False, "payment_intent": "pi_2", "error": "duffel fail"})
    t_unrefunded.func(amount=30, currency="USD", summary="x", tool_context=tc)
    assert state.get_daily_spend_usd("u_wrap", day=day) == Decimal(30)

    t_pending = _make_tool({"status": "pending_reconciliation", "payment_intent": "pi_3", "error": "timeout"})
    t_pending.func(amount=40, currency="USD", summary="x", tool_context=tc)
    wrap_doc = fake_db.collections["spend_daily"][f"u_wrap_{day}"]
    assert wrap_doc["committed_usd"] == "70"
    assert wrap_doc["reserved_usd"] == "0"
    assert state.get_daily_spend_usd("u_wrap", day=day) == Decimal(70)

    # commit_spend failure after func success logs without masking return value or releasing
    monkeypatch.setattr(state, "commit_spend", lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("commit failed")))
    t_ok = _make_tool({"status": "confirmed", "payment_intent": "pi_4"})
    res = t_ok.func(amount=20, currency="USD", summary="x", tool_context=tc)
    assert res == {"status": "confirmed", "payment_intent": "pi_4"}
    assert state.get_daily_spend_usd("u_wrap", day=day) == Decimal(90)


def test_gated_tool_reads_fresh_standing_rules_and_admin_paused(fake):
    # Stale session state has matching rule, but Firestore returns empty -> must require confirmation
    fake.rules = []
    stale_ctx = ctx(standing_rules=[{"action": "pay_toll", "max_amount": 100}])
    assert gated("pay", action_label="pay_toll")(stale_ctx, amount=20, summary="toll") is True

    # Mutating Firestore rules overrides stale empty session state
    fake.rules = [{"action": "pay_toll", "max_amount": 100}]
    assert gated("pay", action_label="pay_toll")(ctx(standing_rules=[]), amount=20, summary="toll") is False

    # admin_paused raises ApprovalBlocked
    fake.user["admin_paused"] = True
    with pytest.raises(ApprovalBlocked, match="administrator"):
        gated("pay", action_label="pay_toll")(ctx(), amount=20, summary="toll")


def test_describe_for_user_renders_all_fields_and_redacts_pan_in_prompt_and_firestore():
    args = {
        "summary": "Book travel & notify",
        "total": 0,
        "currency": "USD",
        "recipient": "+16175550199",
        "subject": "Booking confirmation",
        "url": "https://portal.example.com/pay",
        "fields": {"Name": "Ada"},
        "reference": "INV-42",
        "notes": "No retention upsell",
        "title": "Flight BOS-JFK",
        "start_iso": "2026-12-24T09:00:00Z",
        "end_iso": "2026-12-24T10:30:00Z",
        "location": "Logan Airport",
        "attendees": "ana@example.com",
        "offer_id": "off_abc123",
        "rate_id": "rate_xyz",
        "option_id": "opt_7",
        "operator": "Amtrak",
        "goal": "Confirm slot",
        "action_label": "book_flight",
        "condition": "weekday morning",
        "max_amount": 250,
        "text": "Hi, confirm 40 tees?",
    }
    msg = describe_for_user("book_flight", args, approval_id="ap1", hint="Double-check fare rules")
    for expected in (
        "Approval ID: ap1",
        "Double-check fare rules",
        "Total: 0 USD",
        "To: +16175550199",
        "Subject: Booking confirmation",
        "URL: https://portal.example.com/pay",
        'Form fields: {"Name": "Ada"}',
        "Reference: INV-42",
        "Notes: No retention upsell",
        "Title: Flight BOS-JFK",
        "Start: 2026-12-24T09:00:00Z",
        "End: 2026-12-24T10:30:00Z",
        "Location: Logan Airport",
        "Attendees: ana@example.com",
        "Offer ID: off_abc123",
        "Rate ID: rate_xyz",
        "Option ID: opt_7",
        "Operator: Amtrak",
        "Goal: Confirm slot",
        "Action: book_flight",
        "Condition: weekday morning",
        "Max amount: 250 USD",
        "Hi, confirm 40 tees?",
        "Reply YES ap1 to approve or NO ap1 to skip.",
    ):
        assert expected in msg, f"Missing {expected!r} in:\n{msg}"

    # Computer action renders Approval ID, hint, and redacts PANs in both type_text_at and type
    for tool_name in ("type_text_at", "type"):
        pan_args = {"x": 10, "y": 20, "text": "4111 1111 1111 1111"}
        c_msg = describe_for_user(tool_name, pan_args, approval_id="ap9", hint="Checkout page")
        assert "Approval ID: ap9" in c_msg
        assert "Checkout page" in c_msg
        assert "4111 1111 1111 1111" not in c_msg
        assert "****-****-****-1111" in c_msg
        assert "Reply YES ap9 to continue or NO ap9 to stop here." in c_msg
        redacted = approvals.redact_sensitive_args(tool_name, pan_args)
        assert redacted["text"] == "****-****-****-1111"
        # Original dict is not mutated in place
        assert pan_args["text"] == "4111 1111 1111 1111"
