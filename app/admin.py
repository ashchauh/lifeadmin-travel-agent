"""Operator CLI.
  python -m app.admin enroll <user_id> "<name>" whatsapp=+1617... imessage=+1617... email=a@b.com
  python -m app.admin link-oidc <user_id> <sub>
  python -m app.admin cap <user_id> 3000 | pause <user_id> | resume <user_id> | kill on|off | stats
"""
import sys

from dotenv import load_dotenv

load_dotenv()

from app.harness import state


def _fail(msg: str) -> None:
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(1)


def main(a):
    if not a:
        print(__doc__)
        sys.exit(1)
    cmd = a[0]
    if cmd == "enroll":
        if len(a) < 3:
            _fail("usage: enroll <user_id> <name> [channel=address ...]")
        addrs = dict(x.split("=", 1) for x in a[3:])
        state.enroll_user(a[1], a[2], addrs)
    elif cmd == "link-oidc":
        if len(a) < 3:
            _fail("usage: link-oidc <user_id> <sub>")
        uid = a[1].strip()
        sub = a[2].strip()
        if not uid or not sub:
            _fail("user_id and sub must be non-empty.")
        if not state.get_user(uid):
            _fail(f"user {uid!r} not found.")
        existing = list(state.db().collection("users").where("oidc_sub", "==", sub).limit(2).stream())
        for d in existing:
            doc = d.to_dict() or {}
            owner = doc.get("user_id") or getattr(d, "id", None)
            if owner != uid:
                _fail(f"oidc_sub {sub!r} is already linked to another user ({owner!r}).")
        state.update_user(uid, oidc_sub=sub)
    elif cmd == "cap":
        state.update_user(a[1], daily_cap=float(a[2]))
    elif cmd == "pause":
        state.update_user(a[1], admin_paused=True)
    elif cmd == "resume":
        state.update_user(a[1], admin_paused=False)
    elif cmd == "kill":
        state.db().collection("config").document("global").set({"kill_switch": a[1] == "on"}, merge=True)
    elif cmd == "stats":
        d = state.db()
        users = [u.to_dict() for u in d.collection("users").stream()]
        rec = [r.to_dict() for r in d.collection("receipts").stream()]
        costs = [c.to_dict() for c in d.collection("costs").stream()]
        by_kind = {}
        for r in rec:
            by_kind[r["kind"]] = by_kind.get(r["kind"], 0) + 1
        print(f"users {len(users)} consented {sum(1 for u in users if u.get('consented'))}")
        print(f"actions {len(rec)} by kind {by_kind}")
        print(f"$ moved {sum(float(r.get('amount') or 0) for r in rec):,.2f}  model cost ${sum(c['usd'] for c in costs):,.2f} over {len(costs)} turns")
        by_agent = {}
        for c in costs:
            by_agent[c.get("agent")] = by_agent.get(c.get("agent"), 0) + 1
        print(f"turns by agent {by_agent}")
    else:
        print(__doc__)
        sys.exit(1)
    print("ok")


if __name__ == "__main__":
    main(sys.argv[1:])
