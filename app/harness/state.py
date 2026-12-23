"""All Firestore access, lazily connected."""
import hashlib
import json
import logging
import os
import re
import uuid
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation, Overflow, ROUND_CEILING

import httpx
from google.api_core.exceptions import FailedPrecondition
from google.cloud import firestore

log = logging.getLogger(__name__)
_client = None


def db():
    global _client
    if _client is None:
        _client = firestore.Client(project=os.environ.get("GOOGLE_CLOUD_PROJECT"))
    return _client


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def new_id(n=10) -> str:
    return uuid.uuid4().hex[:n]


# users
def get_user(user_id: str) -> dict | None:
    d = db().collection("users").document(user_id).get()
    return d.to_dict() if d.exists else None


def enroll_user(user_id: str, name: str = "", addresses: dict | None = None) -> None:
    db().collection("users").document(user_id).set({
        "user_id": user_id, "name": name, "enrolled_at": now(), "consented": False,
        "session_id": str(uuid.uuid4()), "profile": {}, "household": {}, "addresses": addresses or {},
        "paused": False, "daily_cap": float(os.environ.get("DEFAULT_DAILY_CAP", "1500"))}, merge=True)


def update_user(user_id: str, **fields) -> None:
    db().collection("users").document(user_id).update(fields)


def update_profile(user_id: str, **fields) -> None:
    db().collection("users").document(user_id).update({f"profile.{k}": v for k, v in fields.items()})


def find_user_by_address(channel: str, address: str) -> dict | None:
    """Look up a user by channel address, failing closed (None) on invalid input or ambiguous matches."""
    if not isinstance(channel, str) or not isinstance(address, str):
        return None
    clean_chan = channel.strip()
    clean_addr = address.strip()
    if not clean_chan or not clean_addr or any(c in clean_chan for c in ("/", ".", " ", "\t", "\n", "\r")):
        return None
    docs = list(db().collection("users").where(f"addresses.{clean_chan}", "==", clean_addr).limit(2).stream())
    if len(docs) == 1:
        return docs[0].to_dict()
    if len(docs) > 1:
        log.warning("Ambiguous address lookup for channel=%s; refusing match.", clean_chan)
    return None


def find_user_by_oidc_sub(sub: str) -> dict | None:
    """Look up a user by Google OIDC subject, failing closed (None) on missing or duplicate links."""
    if not isinstance(sub, str) or not sub.strip():
        return None
    docs = list(db().collection("users").where("oidc_sub", "==", sub.strip()).limit(2).stream())
    if len(docs) != 1:
        return None
    return docs[0].to_dict()


# memories (source-tagged so they can be deleted by source)
def add_memory(user_id: str, text: str, source: str, category: str = "fact") -> str:
    mid = new_id()
    db().collection("memories").document(mid).set({"id": mid, "user_id": user_id, "text": text, "source": source,
                                                   "category": category, "at": now()})
    return mid


def list_memories(user_id: str, limit: int = 50) -> list[dict]:
    try:
        q = db().collection("memories").where("user_id", "==", user_id).order_by("at", direction="DESCENDING").limit(limit)
        return [d.to_dict() for d in q.stream()]
    except Exception:
        try:
            q = db().collection("memories").where("user_id", "==", user_id)
            docs = [d.to_dict() for d in q.stream()]
            docs.sort(key=lambda d: d.get("at", ""), reverse=True)
            return docs[:limit]
        except Exception:
            return []


def delete_memories_by_source(user_id: str, source: str) -> int:
    docs = list(db().collection("memories").where("user_id", "==", user_id).where("source", "==", source).stream())
    for d in docs:
        d.reference.delete()
    return len(docs)


# standing rules
def add_standing_rule(user_id: str, action: str, condition: str, max_amount: float | None) -> str:
    rid = new_id()
    db().collection("standing_rules").document(rid).set({"id": rid, "user_id": user_id, "action": action,
                                                         "condition": condition, "max_amount": max_amount,
                                                         "active": True, "at": now()})
    return rid


def standing_rules(user_id: str) -> list[dict]:
    q = db().collection("standing_rules").where("user_id", "==", user_id).where("active", "==", True)
    return [d.to_dict() for d in q.stream()]


def deactivate_standing_rule(user_id: str, rule_id: str) -> bool:
    """Transactionally verify ownership and deactivate a standing rule."""
    if not isinstance(user_id, str) or not user_id.strip():
        return False
    if not isinstance(rule_id, str) or not rule_id.strip() or rule_id != rule_id.strip() or "/" in rule_id or rule_id in (".", ".."):
        return False
    ref = db().collection("standing_rules").document(rule_id)

    @firestore.transactional
    def _deactivate(tx) -> bool:
        snap = ref.get(transaction=tx)
        if not snap.exists:
            return False
        doc = snap.to_dict() or {}
        if doc.get("user_id") != user_id or not doc.get("active", True):
            return False
        tx.update(ref, {"active": False, "deactivated_at": now()})
        return True

    return bool(_deactivate(db().transaction()))


# approvals
def create_approval(user_id: str, session_id: str, request_id: str, tool: str, args: dict, summary: str) -> str:
    aid = new_id(8)
    db().collection("approvals").document(aid).set({"id": aid, "user_id": user_id, "session_id": session_id,
                                                    "request_id": request_id, "tool": tool, "args": args,
                                                    "summary": summary, "status": "pending", "at": now()})
    return aid


def pending_approval(user_id: str) -> dict | None:
    try:
        q = (db().collection("approvals").where("user_id", "==", user_id).where("status", "==", "pending")
             .order_by("at", direction="DESCENDING").limit(1))
        docs = list(q.stream())
    except Exception:
        # Fallback to in-memory sort if composite index is building
        try:
            q = db().collection("approvals").where("user_id", "==", user_id).where("status", "==", "pending")
            docs = list(q.stream())
            docs.sort(key=lambda d: d.to_dict().get("at", ""), reverse=True)
        except Exception:
            docs = []
    if not docs:
        return None
    a = docs[0].to_dict() or {}
    aid = a.get("id") or getattr(docs[0], "id", "")
    raw_at = a.get("at")
    expired = True
    if isinstance(raw_at, str) and raw_at.strip():
        try:
            created_dt = datetime.fromisoformat(raw_at.strip())
            if created_dt.tzinfo is None:
                created_dt = created_dt.replace(tzinfo=UTC)
            expired = created_dt < datetime.now(UTC) - timedelta(minutes=30)
        except ValueError:
            expired = True
    if expired:
        if isinstance(aid, str) and aid.strip():
            resolve_approval_atomic(user_id, aid, ("pending",), "expired", check_expiry=True)
        return None
    if "id" not in a and isinstance(aid, str) and aid.strip():
        a["id"] = aid
    return a


_APPROVAL_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,128}")


def resolve_approval_atomic(
    user_id: str,
    aid: str,
    from_statuses: Iterable[str],
    to_status: str,
    *,
    check_expiry: bool = True,
    ttl_minutes: int = 30,
) -> tuple[str, dict | None]:
    """Transactionally validate approval ownership, status, and optional expiry before transitioning."""
    if not isinstance(user_id, str) or not user_id.strip():
        return "not_found", None
    if (
        not isinstance(aid, str)
        or not _APPROVAL_ID_RE.fullmatch(aid)
        or (aid.startswith("__") and aid.endswith("__"))
    ):
        return "not_found", None
    allowed_from = frozenset(from_statuses)
    ref = db().collection("approvals").document(aid)

    @firestore.transactional
    def _resolve(tx) -> tuple[str, dict | None]:
        snap = ref.get(transaction=tx)
        if not snap.exists:
            return "not_found", None
        doc = snap.to_dict() or {}
        if doc.get("user_id") != user_id:
            return "not_found", None
        if check_expiry and doc.get("status") == "expired":
            return "expired", {**doc, "id": doc.get("id", aid)}
        if doc.get("status") not in allowed_from:
            return "conflict", {**doc, "id": doc.get("id", aid)}
        now_dt = datetime.now(UTC)
        now_iso = now_dt.isoformat()
        if check_expiry:
            raw_at = doc.get("at")
            expired = True
            if isinstance(raw_at, str) and raw_at:
                try:
                    created_dt = datetime.fromisoformat(raw_at)
                    if created_dt.tzinfo is None:
                        created_dt = created_dt.replace(tzinfo=UTC)
                    expired = created_dt < now_dt - timedelta(minutes=ttl_minutes)
                except ValueError:
                    expired = True
            if expired:
                tx.update(ref, {"status": "expired", "resolved_at": now_iso})
                return "expired", {**doc, "id": doc.get("id", aid), "status": "expired", "resolved_at": now_iso}
        upd: dict = {"status": to_status, "updated_at": now_iso}
        if to_status in ("approved", "declined", "expired", "approved_uncertain"):
            upd["resolved_at"] = now_iso
        tx.update(ref, upd)
        return "ok", {**doc, "id": doc.get("id", aid), **upd}

    return _resolve(db().transaction())


# receipts / spend
def write_receipt(user_id: str, kind: str, detail: dict) -> str:
    rid = new_id()
    db().collection("receipts").document(rid).set({"id": rid, "user_id": user_id, "kind": kind, "at": now(), **detail})
    return rid


_CURRENCY_RE = re.compile(r"[A-Z]{3}")
_MAX_USD_AMOUNT = Decimal("1e12")
_MIN_USD_EXPONENT = -18
_MAX_USD_STR_LEN = 64
_FX_QUANTIZE_UNIT = Decimal("0.000000000001")


def _receipt_amount_usd(doc: dict) -> Decimal:
    """Convert a persisted receipt amount to USD via FX_RATES_TO_USD, failing closed on missing rates."""
    raw_amount = doc.get("amount")
    if raw_amount is None or raw_amount == "":
        return Decimal(0)
    amount = _parse_usd(raw_amount)
    if amount == 0:
        return Decimal(0)
    currency = doc.get("currency")
    if currency is None or currency == "":
        curr = "USD"
    elif isinstance(currency, str):
        curr = currency.strip().upper()
    else:
        raise ValueError("Invalid currency code on receipt.")
    if not _CURRENCY_RE.fullmatch(curr):
        raise ValueError(f"Invalid currency code on receipt: {currency!r}")
    if curr == "USD":
        return amount
    raw_fx = os.environ.get("FX_RATES_TO_USD", "").strip()
    if not raw_fx:
        raise ValueError(f"Cannot convert receipt currency {curr} to USD without FX_RATES_TO_USD.")
    try:
        parsed_fx = json.loads(raw_fx)
    except ValueError as exc:
        raise ValueError("Invalid FX_RATES_TO_USD configuration.") from exc
    if not isinstance(parsed_fx, dict):
        raise ValueError("Invalid FX_RATES_TO_USD configuration.")
    normalized_fx = {str(k).strip().upper(): v for k, v in parsed_fx.items()}
    if curr not in normalized_fx:
        raise ValueError(f"No USD exchange rate configured for {curr}.")
    rate = _parse_usd(normalized_fx[curr])
    if rate <= 0:
        raise ValueError(f"Invalid USD exchange rate for {curr}.")
    try:
        usd = amount * rate
        if not usd.is_finite() or usd > _MAX_USD_AMOUNT:
            raise ValueError("Converted receipt amount exceeds supported range.")
        exp = usd.as_tuple().exponent
        if isinstance(exp, int) and exp < -12:
            usd = usd.quantize(_FX_QUANTIZE_UNIT, rounding=ROUND_CEILING)
    except (InvalidOperation, Overflow) as exc:
        raise ValueError("Converted receipt amount exceeds supported range.") from exc
    return Decimal(0) if usd == 0 else usd


def spent_today(user_id: str) -> float:
    since = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    try:
        q = db().collection("receipts").where("user_id", "==", user_id).where("at", ">=", since)
        total = sum((_receipt_amount_usd(d.to_dict() or {}) for d in q.stream()), Decimal(0))
        return float(total)
    except FailedPrecondition:
        q = db().collection("receipts").where("user_id", "==", user_id)
        total = sum(
            (
                _receipt_amount_usd(doc)
                for d in q.stream()
                for doc in (d.to_dict() or {},)
                if (doc.get("at") or "") >= since
            ),
            Decimal(0),
        )
        return float(total)


def utc_day(dt: datetime | None = None) -> str:
    """Return YYYY-MM-DD in UTC for single-document daily spend accounting."""
    if dt is None:
        utc_dt = datetime.now(UTC)
    elif dt.tzinfo is not None:
        utc_dt = dt.astimezone(UTC)
    else:
        utc_dt = dt.replace(tzinfo=UTC)
    return utc_dt.strftime("%Y-%m-%d")


def _spend_doc_id(user_id: str, day: str) -> str:
    if not isinstance(user_id, str) or not user_id.strip() or "/" in user_id or user_id in (".", ".."):
        raise ValueError("Invalid user_id for spend accounting.")
    if not isinstance(day, str) or not day.strip() or "/" in day:
        raise ValueError("Invalid day for spend accounting.")
    return f"{user_id}_{day}"


def _parse_usd(value, default: str = "0") -> Decimal:
    if value is True or value is False:
        raise ValueError("Boolean is not a valid USD amount.")
    raw = default if value is None else value
    raw_str = raw.strip() if isinstance(raw, str) else str(raw)
    if not raw_str or len(raw_str) > _MAX_USD_STR_LEN:
        raise ValueError(f"Invalid USD amount: {value!r}")
    try:
        dec = Decimal(raw_str)
    except (InvalidOperation, ValueError) as exc:
        raise ValueError(f"Invalid USD amount: {value!r}") from exc
    if not dec.is_finite() or dec < 0 or dec > _MAX_USD_AMOUNT:
        raise ValueError(f"Out-of-range USD amount: {value!r}")
    exp = dec.as_tuple().exponent
    if not isinstance(exp, int) or exp < _MIN_USD_EXPONENT:
        raise ValueError(f"Excessive USD decimal scale: {value!r}")
    return Decimal(0) if dec == 0 else dec


def _format_usd(val: Decimal) -> str:
    if not val.is_finite() or val < 0 or val > _MAX_USD_AMOUNT:
        raise ValueError(f"Out-of-range USD amount: {val!r}")
    exp = val.as_tuple().exponent
    if not isinstance(exp, int) or exp < _MIN_USD_EXPONENT:
        raise ValueError(f"Excessive USD decimal scale: {val!r}")
    if val == 0:
        return "0"
    text = format(val, "f")
    if "." in text:
        text = text.rstrip("0").rstrip(".") or "0"
    return "0" if text in ("-0", "") else text


def _is_expired_iso(expires_at: str | None, now_dt: datetime) -> bool:
    if not isinstance(expires_at, str) or not expires_at:
        return True
    try:
        exp_dt = datetime.fromisoformat(expires_at)
        if exp_dt.tzinfo is None:
            exp_dt = exp_dt.replace(tzinfo=UTC)
        return exp_dt <= now_dt
    except ValueError:
        return True


def get_daily_spend_usd(user_id: str, *, day: str | None = None) -> Decimal:
    """Return committed + active non-expired reserved USD for the UTC day, falling back to spent_today when absent."""
    day_str = day or utc_day()
    snap = db().collection("spend_daily").document(_spend_doc_id(user_id, day_str)).get()
    if not snap.exists:
        return _parse_usd(spent_today(user_id))
    doc = snap.to_dict() or {}
    committed = _parse_usd(doc.get("committed_usd"), "0")
    reserved = _parse_usd(doc.get("reserved_usd"), "0")
    now_dt = datetime.now(UTC)
    reservations = doc.get("reservations") or {}
    expired_total = Decimal(0)
    if isinstance(reservations, dict):
        for entry in reservations.values():
            if (
                isinstance(entry, dict)
                and entry.get("status") == "reserved"
                and _is_expired_iso(entry.get("expires_at"), now_dt)
            ):
                expired_total += _parse_usd(entry.get("amount_usd"), "0")
    active_reserved = max(Decimal(0), reserved - expired_total)
    return committed + active_reserved


def reserve_spend(
    user_id: str,
    amount_usd: Decimal | float | str,
    cap_usd: Decimal | float | str,
    reservation_id: str,
    *,
    ttl_seconds: int = 300,
    day: str | None = None,
) -> bool:
    """Atomically reserve USD against the user's UTC-day spend_daily document, reclaiming expired holds."""
    amount = _parse_usd(amount_usd)
    cap = _parse_usd(cap_usd)
    if amount < 0 or cap < 0:
        raise ValueError("Spend amount and daily cap must be non-negative.")
    if not isinstance(reservation_id, str) or not reservation_id.strip() or "." in reservation_id:
        raise ValueError("Invalid reservation_id.")
    day_str = day or utc_day()
    ref = db().collection("spend_daily").document(_spend_doc_id(user_id, day_str))

    # Compute legacy receipts seed outside the transaction when the daily doc does not exist yet.
    seed_usd: Decimal | None = None
    pre_snap = ref.get()
    if not pre_snap.exists:
        seed_usd = _parse_usd(spent_today(user_id))

    @firestore.transactional
    def _reserve(tx) -> bool:
        now_dt = datetime.now(UTC)
        now_iso = now_dt.isoformat()
        expires_iso = (now_dt + timedelta(seconds=ttl_seconds)).isoformat()
        snap = ref.get(transaction=tx)
        if snap.exists:
            doc = snap.to_dict() or {}
            committed = _parse_usd(doc.get("committed_usd"), "0")
            reserved = _parse_usd(doc.get("reserved_usd"), "0")
            reservations = dict(doc.get("reservations") or {})
        else:
            committed = seed_usd if seed_usd is not None else _parse_usd(spent_today(user_id))
            reserved = Decimal(0)
            reservations = {}

        if reservation_id in reservations:
            existing = reservations[reservation_id]
            return isinstance(existing, dict) and existing.get("status") == "reserved"

        for rid, entry in list(reservations.items()):
            if (
                isinstance(entry, dict)
                and entry.get("status") == "reserved"
                and _is_expired_iso(entry.get("expires_at"), now_dt)
            ):
                entry_amt = _parse_usd(entry.get("amount_usd"), "0")
                reserved = max(Decimal(0), reserved - entry_amt)
                reservations[rid] = {**entry, "status": "expired", "expired_at": now_iso}

        if committed + reserved + amount > cap:
            return False

        reserved += amount
        reservations[reservation_id] = {
            "amount_usd": _format_usd(amount),
            "status": "reserved",
            "expires_at": expires_iso,
            "at": now_iso,
        }
        tx.set(
            ref,
            {
                "user_id": user_id,
                "day": day_str,
                "committed_usd": _format_usd(committed),
                "reserved_usd": _format_usd(reserved),
                "reservations": reservations,
                "updated_at": now_iso,
            },
        )
        return True

    return bool(_reserve(db().transaction()))


def commit_spend(user_id: str, reservation_id: str, *, day: str | None = None) -> bool:
    """Atomically transition a spend reservation to committed (handles expired reservations safely)."""
    day_str = day or utc_day()
    ref = db().collection("spend_daily").document(_spend_doc_id(user_id, day_str))

    @firestore.transactional
    def _commit(tx) -> bool:
        snap = ref.get(transaction=tx)
        if not snap.exists:
            return False
        doc = snap.to_dict() or {}
        reservations = dict(doc.get("reservations") or {})
        entry = reservations.get(reservation_id)
        if not isinstance(entry, dict):
            return False
        prior_status = entry.get("status")
        if prior_status not in ("reserved", "expired"):
            return False
        committed = _parse_usd(doc.get("committed_usd"), "0")
        reserved = _parse_usd(doc.get("reserved_usd"), "0")
        amt = _parse_usd(entry.get("amount_usd"), "0")
        if prior_status == "reserved":
            reserved = max(Decimal(0), reserved - amt)
        committed += amt
        now_iso = now()
        reservations[reservation_id] = {**entry, "status": "committed", "committed_at": now_iso}
        tx.set(
            ref,
            {
                **doc,
                "committed_usd": _format_usd(committed),
                "reserved_usd": _format_usd(reserved),
                "reservations": reservations,
                "updated_at": now_iso,
            },
        )
        return True

    return bool(_commit(db().transaction()))


def release_spend(user_id: str, reservation_id: str, *, day: str | None = None) -> bool:
    """Atomically release an active spend reservation (no-op if already committed, released, expired, or missing)."""
    day_str = day or utc_day()
    ref = db().collection("spend_daily").document(_spend_doc_id(user_id, day_str))

    @firestore.transactional
    def _release(tx) -> bool:
        snap = ref.get(transaction=tx)
        if not snap.exists:
            return False
        doc = snap.to_dict() or {}
        reservations = dict(doc.get("reservations") or {})
        entry = reservations.get(reservation_id)
        if not isinstance(entry, dict) or entry.get("status") != "reserved":
            return False
        reserved = _parse_usd(doc.get("reserved_usd"), "0")
        amt = _parse_usd(entry.get("amount_usd"), "0")
        reserved = max(Decimal(0), reserved - amt)
        now_iso = now()
        reservations[reservation_id] = {**entry, "status": "released", "released_at": now_iso}
        tx.set(
            ref,
            {
                **doc,
                "reserved_usd": _format_usd(reserved),
                "reservations": reservations,
                "updated_at": now_iso,
            },
        )
        return True

    return bool(_release(db().transaction()))


# tasks: holds and standing watches
def create_task(user_id: str, kind: str, description: str, next_run: str | None, interval_min: int | None,
                payload: dict | None = None, status: str = "open") -> str:
    tid = new_id(8)
    db().collection("tasks").document(tid).set({"id": tid, "user_id": user_id, "kind": kind,
                                                "description": description, "status": status,
                                                "next_run": next_run, "interval_min": interval_min,
                                                "payload": payload or {}, "runs": 0, "at": now()})
    return tid


def open_tasks(user_id: str) -> list[dict]:
    q = db().collection("tasks").where("user_id", "==", user_id).where("status", "==", "open")
    return [d.to_dict() for d in q.stream()]


def _is_due_scheduled_task(doc: dict | None, current_iso: str) -> bool:
    if not isinstance(doc, dict) or doc.get("kind") == "call":
        return False
    nr = doc.get("next_run")
    return isinstance(nr, str) and bool(nr.strip()) and nr <= current_iso


def due_tasks() -> list[dict]:
    current = now()
    try:
        q = db().collection("tasks").where("status", "==", "open").where("next_run", "<=", current)
        return [doc for d in q.stream() for doc in (d.to_dict(),) if _is_due_scheduled_task(doc, current)]
    except Exception:
        # Fallback to in-memory filter if composite index is building
        try:
            q = db().collection("tasks").where("status", "==", "open")
            return [doc for d in q.stream() for doc in (d.to_dict(),) if _is_due_scheduled_task(doc, current)]
        except Exception:
            return []


def lease_due_tasks(owner_token: str, *, lease_seconds: int = 300, limit: int = 50) -> list[dict]:
    """Claim due scheduled tasks transactionally with a TTL lease, excluding open call tasks."""
    if not isinstance(owner_token, str) or not owner_token.strip():
        raise ValueError("owner_token must be a non-empty string.")
    if lease_seconds <= 0 or limit <= 0:
        raise ValueError("lease_seconds and limit must be positive.")
    clean_owner = owner_token.strip()
    candidates = due_tasks()
    if not candidates:
        return []
    client = db()
    claimed: list[dict] = []
    for cand in candidates:
        if len(claimed) >= limit:
            break
        tid = cand.get("id") if isinstance(cand, dict) else None
        if (
            not isinstance(tid, str)
            or not _APPROVAL_ID_RE.fullmatch(tid)
            or (tid.startswith("__") and tid.endswith("__"))
        ):
            continue
        ref = client.collection("tasks").document(tid)

        @firestore.transactional
        def _claim_due(tx, task_ref=ref, task_id=tid) -> dict | None:
            snap = task_ref.get(transaction=tx)
            if not snap.exists:
                return None
            doc = snap.to_dict() or {}
            now_dt = datetime.now(UTC)
            now_iso = now_dt.isoformat()
            if doc.get("status") != "open" or not _is_due_scheduled_task(doc, now_iso):
                return None
            raw_lease = doc.get("lease_until")
            if isinstance(raw_lease, str) and raw_lease.strip() and not _is_expired_iso(raw_lease, now_dt):
                if doc.get("lease_owner") != clean_owner:
                    return None
            lease_until = (now_dt + timedelta(seconds=lease_seconds)).isoformat()
            upd = {"lease_owner": clean_owner, "lease_until": lease_until, "leased_at": now_iso}
            tx.update(task_ref, upd)
            return {**doc, "id": doc.get("id") or task_id, **upd}

        leased_doc = _claim_due(client.transaction())
        if leased_doc is not None:
            claimed.append(leased_doc)
    return claimed


def release_task_lease(tid: str, owner_token: str) -> bool:
    """Release an active task lease if currently held by owner_token."""
    if (
        not isinstance(tid, str)
        or not _APPROVAL_ID_RE.fullmatch(tid)
        or (tid.startswith("__") and tid.endswith("__"))
    ):
        return False
    if not isinstance(owner_token, str) or not owner_token.strip():
        return False
    clean_owner = owner_token.strip()
    client = db()
    ref = client.collection("tasks").document(tid)

    @firestore.transactional
    def _release(tx) -> bool:
        snap = ref.get(transaction=tx)
        if not snap.exists:
            return False
        doc = snap.to_dict() or {}
        if doc.get("lease_owner") != clean_owner:
            return False
        tx.update(ref, {"lease_owner": None, "lease_until": None})
        return True

    return bool(_release(client.transaction()))


def bump_task(tid: str, interval_min: int | None) -> None:
    upd = {"runs": firestore.Increment(1), "last_run": now(), "lease_owner": None, "lease_until": None}
    if interval_min:
        upd["next_run"] = (datetime.now(timezone.utc) + timedelta(minutes=interval_min)).isoformat()
    else:
        upd["status"] = "done"
    db().collection("tasks").document(tid).update(upd)


def close_task(tid: str, status: str = "done") -> None:
    db().collection("tasks").document(tid).update({"status": status, "closed_at": now()})


def close_task_for_user(user_id: str, tid: str, status: str = "done") -> bool:
    """Transactionally verify task ownership and close the task; return False if missing or owned by another user."""
    if not isinstance(user_id, str) or not user_id.strip():
        return False
    if not isinstance(tid, str) or not tid.strip() or tid != tid.strip() or "/" in tid or tid in (".", ".."):
        return False
    ref = db().collection("tasks").document(tid)

    @firestore.transactional
    def _close_in_tx(tx) -> bool:
        snap = ref.get(transaction=tx)
        if not snap.exists:
            return False
        doc = snap.to_dict() or {}
        if doc.get("user_id") != user_id:
            return False
        tx.update(ref, {"status": status, "closed_at": now()})
        return True

    return bool(_close_in_tx(db().transaction()))


def update_task_payload(tid: str, fields: dict, status: str | None = None) -> None:
    """Update specific payload keys using dot-notation and optionally transition task status."""
    upd: dict = {}
    for k, v in (fields or {}).items():
        if not isinstance(k, str) or not k or "." in k:
            raise ValueError(f"Invalid payload field name: {k!r}")
        upd[f"payload.{k}"] = v
    if status is not None:
        upd["status"] = status
    if upd:
        db().collection("tasks").document(tid).update(upd)


_CALL_TERMINAL_STATUSES = frozenset({"done", "failed", "busy", "no-answer", "orphaned"})


def activate_call_task(tid: str, call_sid: str) -> bool:
    """Attach payload.call_sid and promote pending -> open without reopening an already-closed call task."""
    if (
        not isinstance(tid, str)
        or not _APPROVAL_ID_RE.fullmatch(tid)
        or (tid.startswith("__") and tid.endswith("__"))
    ):
        return False
    if not isinstance(call_sid, str) or not call_sid.strip():
        return False
    clean_sid = call_sid.strip()
    ref = db().collection("tasks").document(tid)

    @firestore.transactional
    def _activate_in_tx(tx) -> bool:
        snap = ref.get(transaction=tx)
        if not snap.exists:
            return False
        doc = snap.to_dict() or {}
        if doc.get("kind") != "call":
            return False
        raw_payload = doc.get("payload")
        payload: dict = raw_payload if isinstance(raw_payload, dict) else {}
        existing_sid = payload.get("call_sid")
        if isinstance(existing_sid, str) and existing_sid.strip():
            if existing_sid.strip() != clean_sid:
                return False
        upd: dict = {}
        if not (isinstance(existing_sid, str) and existing_sid.strip()):
            upd["payload.call_sid"] = clean_sid
        if doc.get("status") == "pending":
            upd["status"] = "open"
        if upd:
            tx.update(ref, upd)
        return doc.get("status") in ("pending", "open")

    return bool(_activate_in_tx(db().transaction()))


def claim_call_task(call_sid: str, terminal_status: str, *, task_id: str | None = None) -> dict | None:
    """Atomically claim a pending/open call task by task_id or payload.call_sid and close it."""
    if not isinstance(call_sid, str) or not call_sid.strip():
        return None
    if terminal_status not in _CALL_TERMINAL_STATUSES:
        raise ValueError(f"Invalid call terminal status: {terminal_status!r}")
    clean_sid = call_sid.strip()
    if task_id is not None:
        if (
            not isinstance(task_id, str)
            or not _APPROVAL_ID_RE.fullmatch(task_id)
            or (task_id.startswith("__") and task_id.endswith("__"))
        ):
            return None
        tid = task_id
    else:
        matches = list(db().collection("tasks").where("payload.call_sid", "==", clean_sid).limit(2).stream())
        if len(matches) != 1:
            return None
        match_doc = matches[0].to_dict() or {}
        raw_tid = getattr(matches[0], "id", None) or match_doc.get("id")
        if not isinstance(raw_tid, str) or not raw_tid.strip():
            return None
        tid = raw_tid
    ref = db().collection("tasks").document(tid)

    @firestore.transactional
    def _claim_in_tx(tx) -> dict | None:
        snap = ref.get(transaction=tx)
        if not snap.exists:
            return None
        doc = snap.to_dict() or {}
        if doc.get("kind") != "call" or doc.get("status") not in ("pending", "open"):
            return None
        payload = dict(doc.get("payload") or {}) if isinstance(doc.get("payload"), dict) else {}
        existing_sid = payload.get("call_sid")
        if isinstance(existing_sid, str) and existing_sid.strip() and existing_sid.strip() != clean_sid:
            return None
        closed_at = now()
        upd: dict = {"status": terminal_status, "closed_at": closed_at}
        if not existing_sid:
            upd["payload.call_sid"] = clean_sid
            payload["call_sid"] = clean_sid
        tx.update(ref, upd)
        return {**doc, "id": doc.get("id") or tid, "payload": payload, "status": terminal_status, "closed_at": closed_at}

    return _claim_in_tx(db().transaction())


# vendor threads (durable multi-user negotiation ownership mapping)
def normalize_vendor_phone(phone: str) -> str:
    """Normalize a vendor WhatsApp/SMS phone string, stripping whitespace and optional 'whatsapp:' prefix."""
    if not isinstance(phone, str):
        return ""
    cleaned = phone.strip()
    if cleaned.lower().startswith("whatsapp:"):
        cleaned = cleaned[len("whatsapp:") :].strip()
    return cleaned


def vendor_phone_hash(phone: str) -> str:
    """Return the SHA-256 hex digest of a normalized vendor phone number."""
    cleaned = normalize_vendor_phone(phone)
    if not cleaned:
        raise ValueError("phone must be a non-empty string.")
    return hashlib.sha256(cleaned.encode("utf-8")).hexdigest()


def record_vendor_thread(user_id: str, phone: str, *, vendor_tag: str = "", sid: str = "") -> str:
    """Atomically upsert a deterministic per-(phone, user) vendor_threads record."""
    if not isinstance(user_id, str) or not user_id.strip():
        raise ValueError("user_id must be a non-empty string.")
    clean_uid = user_id.strip()
    clean_phone = normalize_vendor_phone(phone)
    if not clean_phone:
        raise ValueError("phone must be a non-empty string.")
    ph = hashlib.sha256(clean_phone.encode("utf-8")).hexdigest()
    uh = hashlib.sha256(clean_uid.encode("utf-8")).hexdigest()[:16]
    doc_id = f"{ph}_{uh}"
    db().collection("vendor_threads").document(doc_id).set(
        {
            "user_id": clean_uid,
            "phone": clean_phone,
            "phone_hash": ph,
            "vendor_tag": vendor_tag if isinstance(vendor_tag, str) else "",
            "last_sid": sid if isinstance(sid, str) else "",
            "updated_at": now(),
        },
        merge=True,
    )
    return doc_id


def lookup_vendor_thread_owner(phone: str) -> str | None:
    """Resolve the unique user owning an outbound vendor thread, failing closed (None) on ambiguity or error."""
    clean_phone = normalize_vendor_phone(phone)
    if not clean_phone:
        return None
    ph = hashlib.sha256(clean_phone.encode("utf-8")).hexdigest()
    coll = db().collection("vendor_threads")
    try:
        docs = list(coll.where("phone_hash", "==", ph).order_by("updated_at", direction="DESCENDING").limit(2).stream())
    except Exception:
        try:
            docs = list(coll.where("phone_hash", "==", ph).limit(2).stream())
        except Exception:
            log.warning("Failed to query vendor_threads; failing closed.", exc_info=True)
            return None
    owners: set[str] = set()
    for d in docs:
        uid = (d.to_dict() or {}).get("user_id")
        if isinstance(uid, str) and uid.strip():
            owners.add(uid.strip())
    if len(owners) == 1 and len(docs) == 1:
        return next(iter(owners))
    if len(docs) > 1 or len(owners) > 1:
        log.warning("Ambiguous vendor_threads match (%d docs, %d owners); failing closed.", len(docs), len(owners))
    return None


# misc
def config() -> dict:
    d = db().collection("config").document("global").get()
    return d.to_dict() if d.exists else {"kill_switch": False}


def log_cost(user_id: str, session_id: str, in_tok: int, out_tok: int, tool_calls: int, usd: float, agent: str) -> None:
    db().collection("costs").add({"user_id": user_id, "session_id": session_id, "input_tokens": in_tok,
                                  "output_tokens": out_tok, "tool_calls": tool_calls, "usd": usd,
                                  "agent": agent, "at": now()})


def log_message(user_id: str, direction: str, text: str, channel: str) -> None:
    db().collection("messages").add({"user_id": user_id, "direction": direction, "text": text[:4000],
                                     "channel": channel, "at": now()})


def _delete_refs_in_batches(client, refs: list, *, batch_size: int = 450) -> None:
    """Delete Firestore DocumentReferences in chunked write batches (fallback to direct delete on minimal mocks)."""
    if not refs:
        return
    batch_factory = getattr(client, "batch", None)
    if callable(batch_factory):
        for i in range(0, len(refs), batch_size):
            batch = batch_factory()
            for ref in refs[i : i + batch_size]:
                batch.delete(ref)
            batch.commit()
    else:
        for ref in refs:
            ref.delete()


def delete_user_data(user_id: str) -> dict:
    """Revoke OAuth grant (best-effort), purge all user collections including spend_daily, and log hashed audit."""
    if not isinstance(user_id, str) or not user_id.strip():
        raise ValueError("user_id must be a non-empty string.")
    clean_uid = user_id.strip()
    client = db()

    oauth_revoked = False
    user = get_user(clean_uid)
    oauth_cfg = user.get("google_oauth") if isinstance(user, dict) else None
    if isinstance(oauth_cfg, dict):
        tok = oauth_cfg.get("refresh_token") or oauth_cfg.get("access_token")
        if isinstance(tok, str) and tok.strip():
            try:
                resp = httpx.post("https://oauth2.googleapis.com/revoke", data={"token": tok.strip()}, timeout=5.0)
                oauth_revoked = resp.status_code == 200
                if not oauth_revoked:
                    log.warning("Google OAuth revocation returned HTTP %s for user_hash=%s", resp.status_code, hashlib.sha256(clean_uid.encode("utf-8")).hexdigest()[:12])
            except Exception:
                log.warning("Failed to revoke Google OAuth token during account deletion", exc_info=True)

    removed: dict[str, int] = {}
    refs_to_delete: list = []
    for coll in ("memories", "standing_rules", "approvals", "receipts", "spend_daily", "tasks", "costs", "messages", "vendor_threads"):
        docs = list(client.collection(coll).where("user_id", "==", clean_uid).stream())
        removed[coll] = len(docs)
        refs_to_delete.extend(d.reference for d in docs)
    refs_to_delete.append(client.collection("users").document(clean_uid))
    _delete_refs_in_batches(client, refs_to_delete)

    client.collection("deletions").add({
        "user_id_hash": hashlib.sha256(clean_uid.encode("utf-8")).hexdigest(),
        "at": now(),
        "removed": removed,
        "oauth_revoked": oauth_revoked,
    })
    return removed
