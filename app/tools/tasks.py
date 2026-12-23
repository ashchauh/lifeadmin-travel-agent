"""Holds and standing watches. A hold keeps a task open across the conversation ("still holding that Uber").
A watch re-runs on a schedule (cancellation tickets, restocks, court slots) and wakes the agent when due."""
from datetime import datetime, timedelta, timezone

from google.adk.tools import ToolContext

from app.harness import state


def hold_task(tool_context: ToolContext, description: str, remind_in_minutes: int = 20, payload: dict | None = None) -> dict:
    """Keep something open and come back to it if the user goes quiet. Free.

    Args:
        description: e.g. "Uber to Logan at 6, waiting for the user to say go".
        remind_in_minutes: when to nudge if no answer.
        payload: anything needed to resume (offer ids, links).
    """
    nxt = (datetime.now(timezone.utc) + timedelta(minutes=remind_in_minutes)).isoformat()
    tid = state.create_task(tool_context.state["user_id"], "hold", description, nxt, None, payload)
    return {"task_id": tid, "nudge_at": nxt}


def create_watch(tool_context: ToolContext, description: str, check_every_minutes: int, payload: dict | None = None,
                 action_label: str = "") -> dict:
    """Set up a standing watch: recheck something on a schedule and act or notify when it changes. Free to create;
    any purchase the watch makes is still gated unless a standing rule covers action_label.

    Args:
        description: e.g. "IMAX Dune Sat 7pm: grab 2 seats if a cancellation appears".
        check_every_minutes: 5-1440.
        payload: url, search terms, seat count, max price.
        action_label: the standing-rule label if the user pre-approved the action.
    """
    every = min(max(check_every_minutes, 5), 1440)
    nxt = (datetime.now(timezone.utc) + timedelta(minutes=every)).isoformat()
    tid = state.create_task(tool_context.state["user_id"], "watch", description, nxt, every, {**(payload or {}), "action_label": action_label})
    return {"task_id": tid, "first_check": nxt}


ALLOWED_TASK_OUTCOMES = frozenset({"done", "cancelled", "failed"})


def close_task(tool_context: ToolContext, task_id: str, outcome: str) -> dict:
    """Mark a hold or watch finished.

    Args:
        task_id: from hold_task / create_watch / the open task list.
        outcome: "done", "cancelled", or "failed".
    """
    if not isinstance(outcome, str) or outcome not in ALLOWED_TASK_OUTCOMES:
        return {"error": f"Invalid outcome {outcome!r}. Allowed values: done, cancelled, failed."}
    if not isinstance(task_id, str) or not task_id.strip() or "/" in task_id or task_id.strip() in (".", ".."):
        return {"error": "Invalid task_id."}
    uid = tool_context.state.get("user_id")
    if not isinstance(uid, str) or not uid.strip():
        return {"error": "Missing user identity."}
    clean_id = task_id.strip()
    if not state.close_task_for_user(uid, clean_id, outcome):
        return {"error": "Task not found or not authorized."}
    return {"closed": clean_id, "outcome": outcome}


def list_open_tasks(tool_context: ToolContext) -> dict:
    """What is currently held or being watched."""
    return {"tasks": state.open_tasks(tool_context.state["user_id"])}
