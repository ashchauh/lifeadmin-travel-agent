import pytest
from types import SimpleNamespace as NS

from app.harness import approvals
from app.harness.approvals import ApprovalBlocked, _matches_standing_rule, describe_for_user, gated


def ctx(**st):
    return NS(state={"user_id": "u1", **st})


@pytest.fixture
def fake(monkeypatch):
    f = NS(cfg={"kill_switch": False}, user={"daily_cap": 500.0, "paused": False}, spent=0.0)
    monkeypatch.setattr(approvals.state, "config", lambda: f.cfg)
    monkeypatch.setattr(approvals.state, "get_user", lambda u: f.user)
    monkeypatch.setattr(approvals.state, "spent_today", lambda u: f.spent)
    return f


def test_money_requires_confirmation_by_default(fake):
    assert gated("pay")(ctx(), amount=40, summary="toll") is True


def test_standing_rule_skips_confirmation(fake):
    rules = [{"action": "pay_toll", "max_amount": 50}]
    assert gated("pay")(ctx(standing_rules=rules), action_label="pay_toll", amount=40, summary="toll") is False


def test_standing_rule_respects_cap(fake):
    rules = [{"action": "pay_toll", "max_amount": 50}]
    assert gated("pay")(ctx(standing_rules=rules), action_label="pay_toll", amount=90, summary="toll") is True


def test_credentials_never_covered_by_rule(fake):
    rules = [{"action": "login", "max_amount": None}]
    assert gated("login")(ctx(standing_rules=rules), action_label="login") is True


def test_kill_switch_blocks(fake):
    fake.cfg["kill_switch"] = True
    with pytest.raises(ApprovalBlocked):
        gated("pay")(ctx(), amount=1, summary="x")


def test_daily_cap_blocks(fake):
    fake.spent = 480
    with pytest.raises(ApprovalBlocked, match="daily limit"):
        gated("book")(ctx(), total="30.00", summary="x")


def test_describe_shows_exact_text_and_total():
    d = describe_for_user("send_whatsapp", {"summary": "Ask vendor for quote", "recipient": "+91 98", "text": "Hi, 40 tees?"})
    assert "To: +91 98" in d and "Hi, 40 tees?" in d and "YES" in d
    d2 = describe_for_user("pay_on_site", {"summary": "Pay toll", "amount": 12.5, "currency": "USD"})
    assert "Total: 12.5 USD" in d2


def test_match_uses_action_label_or_kind():
    assert _matches_standing_rule([{"action": "book"}], "book", {}) is True
    assert _matches_standing_rule([{"action": "book_padel"}], "book", {"action_label": "book_padel"}) is True
    assert _matches_standing_rule([{"action": "book_padel"}], "book", {}) is False
