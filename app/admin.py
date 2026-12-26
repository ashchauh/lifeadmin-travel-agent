"""Operator CLI.
  python -m app.admin enroll <user_id> "<name>" [whatsapp=+1617... imessage=+1617... email=a@b.com ...]
  python -m app.admin link-oidc <user_id> <sub>
  python -m app.admin cap <user_id> 3000 | pause <user_id> | resume <user_id> | kill on|off | stats
"""
import argparse
import email.utils
import hashlib
import math
import re
import sys
from typing import NoReturn

from dotenv import load_dotenv

load_dotenv()

from app.harness import state

_ALLOWED_CHANNELS = frozenset({"whatsapp", "imessage", "sms", "email", "web", "mobile"})
_E164_RE = re.compile(r"^\+[1-9]\d{6,14}$")


def _fail(msg: str) -> NoReturn:
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(1)


def _has_control_chars(val: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in val)


def _validate_user_id(raw: str) -> str:
    uid = raw.strip()
    if (
        not uid
        or uid in (".", "..")
        or _has_control_chars(uid)
        or any(ch.isspace() or ch == "/" for ch in uid)
        or (uid.startswith("__") and uid.endswith("__"))
    ):
        _fail("user_id must be a non-empty identifier without whitespace, slashes, or control characters.")
    return uid


def _safe_float(val: object) -> float:
    if val is None or isinstance(val, bool):
        return 0.0
    try:
        parsed = float(val)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return 0.0
    return parsed if math.isfinite(parsed) else 0.0


def _validate_email(raw: str) -> str:
    if _has_control_chars(raw):
        _fail("invalid control character in email address.")
    stripped = raw.strip()
    parsed = [(n, a.strip().lower()) for n, a in email.utils.getaddresses([stripped]) if a and a.strip()]
    if len(parsed) != 1:
        _fail(f"invalid email address {raw!r}.")
    addr = parsed[0][1]
    if _has_control_chars(addr) or any(ch.isspace() for ch in addr):
        _fail(f"invalid email address {raw!r}.")
    local, sep, domain = addr.partition("@")
    if (
        sep != "@"
        or not local
        or not domain
        or "@" in domain
        or "." not in domain
        or domain.startswith(".")
        or domain.endswith(".")
        or ".." in domain
    ):
        _fail(f"invalid email address {raw!r}.")
    return addr


def _validate_address(channel: str, raw_addr: str) -> str:
    if _has_control_chars(raw_addr):
        _fail(f"invalid control character in {channel} address.")
    cleaned = raw_addr.strip()
    if not cleaned:
        _fail(f"{channel} address must be non-empty.")
    if channel in ("whatsapp", "sms"):
        if cleaned.lower().startswith("whatsapp:"):
            cleaned = cleaned[len("whatsapp:") :].strip()
        if not _E164_RE.fullmatch(cleaned):
            _fail(f"invalid E.164 phone number for {channel}: {raw_addr!r}.")
        return cleaned
    if channel == "email":
        return _validate_email(cleaned)
    if channel == "imessage":
        if _E164_RE.fullmatch(cleaned):
            return cleaned
        if "@" in cleaned:
            return _validate_email(cleaned)
        _fail(f"invalid imessage address {raw_addr!r} (expected E.164 phone or email).")
    if any(ch.isspace() or ch == "/" for ch in cleaned):
        _fail(f"invalid {channel} address {raw_addr!r}.")
    return cleaned


def _parse_addresses(pairs: list[str]) -> dict[str, str]:
    addrs: dict[str, str] = {}
    for item in pairs:
        if "=" not in item:
            _fail(f"address must be channel=address (got {item!r}).")
        raw_chan, raw_addr = item.split("=", 1)
        chan = raw_chan.strip().lower()
        if chan not in _ALLOWED_CHANNELS:
            _fail(f"unsupported channel {raw_chan!r}; expected one of {sorted(_ALLOWED_CHANNELS)}.")
        if chan in addrs:
            _fail(f"duplicate channel {chan!r} in enroll arguments.")
        addrs[chan] = _validate_address(chan, raw_addr)
    return addrs


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m app.admin", description="LifeAdmin operator CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_enroll = sub.add_parser("enroll", help="Enroll a user with validated channel addresses")
    p_enroll.add_argument("user_id")
    p_enroll.add_argument("name")
    p_enroll.add_argument("addresses", nargs="*", help="Optional channel=address pairs")

    p_link = sub.add_parser("link-oidc", help="Link a Google OIDC subject (sub) to an enrolled user")
    p_link.add_argument("user_id")
    p_link.add_argument("sub")

    p_cap = sub.add_parser("cap", help="Set finite non-negative daily spend cap (USD)")
    p_cap.add_argument("user_id")
    p_cap.add_argument("amount")

    p_pause = sub.add_parser("pause", help="Administratively pause a user account")
    p_pause.add_argument("user_id")

    p_resume = sub.add_parser("resume", help="Clear administrative pause on a user account")
    p_resume.add_argument("user_id")

    p_kill = sub.add_parser("kill", help="Enable or disable global kill switch")
    p_kill.add_argument("state", choices=("on", "off"))

    p_unquarantine = sub.add_parser(
        "unquarantine-profile",
        help="Clear a quarantined browser profile lease after verifying all writers have stopped",
    )
    p_unquarantine.add_argument("user_id")
    p_unquarantine.add_argument(
        "--confirm-writers-stopped",
        action="store_true",
        help="Confirm all browser worker writers for this profile have stopped before clearing quarantine",
    )

    sub.add_parser("stats", help="Print aggregate usage, receipt, and model cost statistics")
    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.cmd == "enroll":
        uid = _validate_user_id(args.user_id)
        name = args.name.strip()
        if not name or _has_control_chars(name):
            _fail("name must be non-empty and free of control characters.")
        addrs = _parse_addresses(args.addresses)
        users_coll = state.db().collection("users")
        for chan, clean_addr in addrs.items():
            existing = list(users_coll.where(f"addresses.{chan}", "==", clean_addr).limit(2).stream())
            for d in existing:
                doc = d.to_dict() or {}
                owner = doc.get("user_id") or getattr(d, "id", None)
                if owner != uid:
                    _fail(f"address {chan}={clean_addr!r} is already linked to another user ({owner!r}).")
        state.enroll_user(uid, name, addrs)
    elif args.cmd == "link-oidc":
        uid = _validate_user_id(args.user_id)
        sub = args.sub.strip()
        if not sub or _has_control_chars(sub):
            _fail("sub must be a non-empty string.")
        if not state.get_user(uid):
            _fail(f"user {uid!r} not found.")
        existing = list(state.db().collection("users").where("oidc_sub", "==", sub).limit(2).stream())
        for d in existing:
            doc = d.to_dict() or {}
            owner = doc.get("user_id") or getattr(d, "id", None)
            if owner != uid:
                _fail(f"oidc_sub {sub!r} is already linked to another user ({owner!r}).")
        state.update_user(uid, oidc_sub=sub)
    elif args.cmd == "cap":
        uid = _validate_user_id(args.user_id)
        try:
            cap_val = float(args.amount)
        except ValueError:
            _fail(f"daily_cap must be a finite non-negative number (got {args.amount!r}).")
        if not math.isfinite(cap_val) or cap_val < 0:
            _fail(f"daily_cap must be a finite non-negative number (got {args.amount!r}).")
        if not state.get_user(uid):
            _fail(f"user {uid!r} not found.")
        state.update_user(uid, daily_cap=cap_val)
    elif args.cmd == "pause":
        uid = _validate_user_id(args.user_id)
        if not state.get_user(uid):
            _fail(f"user {uid!r} not found.")
        state.update_user(uid, admin_paused=True)
    elif args.cmd == "resume":
        uid = _validate_user_id(args.user_id)
        if not state.get_user(uid):
            _fail(f"user {uid!r} not found.")
        state.update_user(uid, admin_paused=False)
    elif args.cmd == "kill":
        state.db().collection("config").document("global").set({"kill_switch": args.state == "on"}, merge=True)
    elif args.cmd == "unquarantine-profile":
        uid = _validate_user_id(args.user_id)
        if not args.confirm_writers_stopped:
            _fail("--confirm-writers-stopped is required after verifying all browser writers have stopped.")
        doc_id = hashlib.sha256(uid.encode("utf-8")).hexdigest()
        ref = state.db().collection("browser_profile_leases").document(doc_id)
        snap = ref.get()
        doc = (snap.to_dict() or {}) if snap.exists else {}
        if not snap.exists or "quarantined" not in doc:
            _fail(f"profile for {uid!r} is not quarantined.")
        ref.delete()
    elif args.cmd == "stats":
        d = state.db()
        users = [u.to_dict() or {} for u in d.collection("users").stream()]
        rec = [r.to_dict() or {} for r in d.collection("receipts").stream()]
        costs = [c.to_dict() or {} for c in d.collection("costs").stream()]
        by_kind: dict[str, int] = {}
        for r in rec:
            kind = str(r.get("kind") or "unknown")
            by_kind[kind] = by_kind.get(kind, 0) + 1
        print(f"users {len(users)} consented {sum(1 for u in users if u.get('consented'))}")
        print(f"actions {len(rec)} by kind {by_kind}")
        print(f"$ moved {sum(_safe_float(r.get('amount')) for r in rec):,.2f}  model cost ${sum(_safe_float(c.get('usd')) for c in costs):,.2f} over {len(costs)} turns")
        by_agent: dict[str, int] = {}
        for c in costs:
            agent = str(c.get("agent") or "unknown")
            by_agent[agent] = by_agent.get(agent, 0) + 1
        print(f"turns by agent {by_agent}")

    print("ok")


if __name__ == "__main__":
    main(sys.argv[1:])
