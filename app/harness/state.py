"""All Firestore access, lazily connected."""
import os
import uuid
from datetime import datetime, timezone, timedelta

from google.cloud import firestore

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
    docs = list(db().collection("users").where(f"addresses.{channel}", "==", address).limit(1).stream())
    return docs[0].to_dict() if docs else None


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
    a = docs[0].to_dict()
    if datetime.fromisoformat(a["at"]) < datetime.now(timezone.utc) - timedelta(minutes=30):
        resolve_approval(a["id"], "expired")
        return None
    return a


def resolve_approval(aid: str, status: str) -> None:
    db().collection("approvals").document(aid).update({"status": status, "resolved_at": now()})


# receipts / spend
def write_receipt(user_id: str, kind: str, detail: dict) -> str:
    rid = new_id()
    db().collection("receipts").document(rid).set({"id": rid, "user_id": user_id, "kind": kind, "at": now(), **detail})
    return rid


def spent_today(user_id: str) -> float:
    since = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    try:
        q = db().collection("receipts").where("user_id", "==", user_id).where("at", ">=", since)
        return sum(float(d.to_dict().get("amount", 0) or 0) for d in q.stream())
    except Exception:
        try:
            q = db().collection("receipts").where("user_id", "==", user_id)
            return sum(float(d.to_dict().get("amount", 0) or 0) for d in q.stream() if (d.to_dict().get("at") or "") >= since)
        except Exception:
            return 0.0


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


def due_tasks() -> list[dict]:
    try:
        q = db().collection("tasks").where("status", "==", "open").where("next_run", "<=", now())
        return [d.to_dict() for d in q.stream()]
    except Exception:
        # Fallback to in-memory filter if composite index is building
        try:
            q = db().collection("tasks").where("status", "==", "open")
            current = now()
            return [d.to_dict() for d in q.stream() if (d.to_dict().get("next_run") or "") <= current]
        except Exception:
            return []


def bump_task(tid: str, interval_min: int | None) -> None:
    upd = {"runs": firestore.Increment(1), "last_run": now()}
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


def delete_user_data(user_id: str) -> dict:
    removed = {}
    for coll in ("memories", "standing_rules", "approvals", "receipts", "tasks", "costs", "messages"):
        docs = list(db().collection(coll).where("user_id", "==", user_id).stream())
        for d in docs:
            d.reference.delete()
        removed[coll] = len(docs)
    db().collection("users").document(user_id).delete()
    db().collection("deletions").add({"user_id": user_id, "at": now(), "removed": removed})
    return removed
