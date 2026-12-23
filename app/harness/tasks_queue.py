"""Durable Cloud Tasks REST v2 enqueue helper for asynchronous webhook turns."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import re
import threading
import urllib.parse
import weakref
from typing import Any, Literal

import google.auth
from google.auth.transport import requests as google_auth_requests
import httpx

from app.envelope import Inbound

_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
_CRED_LOCK = threading.Lock()
_CREDS: Any = None
_TOKEN_REQUEST: google_auth_requests.Request | None = None
_HTTP_CLIENTS: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, httpx.AsyncClient] = weakref.WeakKeyDictionary()


def dispatch_mode() -> Literal["inline", "cloud_tasks"]:
    """Determine webhook execution mode: explicit ASYNC_DISPATCH_MODE, or cloud_tasks in Cloud Run / queued setups."""
    raw = os.environ.get("ASYNC_DISPATCH_MODE", "").strip().lower()
    if raw:
        if raw == "inline":
            return "inline"
        if raw == "cloud_tasks":
            return "cloud_tasks"
        raise ValueError(f"Unsupported ASYNC_DISPATCH_MODE: {raw!r}")
    if os.environ.get("CLOUD_TASKS_QUEUE", "").strip() or os.environ.get("K_SERVICE", "").strip():
        return "cloud_tasks"
    return "inline"


def _validate_segment(val: str, name: str) -> str:
    cleaned = val.strip() if isinstance(val, str) else ""
    if (
        not cleaned
        or ".." in cleaned
        or cleaned.startswith(".")
        or cleaned.endswith(".")
        or not _SEGMENT_RE.fullmatch(cleaned)
    ):
        raise ValueError(f"Invalid or missing {name} segment.")
    return cleaned


def _validate_public_base(raw: str) -> str:
    cleaned = raw.strip().rstrip("/") if isinstance(raw, str) else ""
    if not cleaned:
        raise ValueError("PUBLIC_BASE_URL is required for Cloud Tasks dispatch.")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
        raise ValueError("Invalid characters in PUBLIC_BASE_URL.")
    parsed = urllib.parse.urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    allow_http = os.environ.get("ALLOW_LOCAL_WEBHOOK_URL", "").strip().lower() == "true"
    if scheme != "https" and not (allow_http and scheme == "http"):
        raise ValueError("PUBLIC_BASE_URL must use https:// for Cloud Tasks.")
    if not parsed.netloc or parsed.username is not None or parsed.password is not None:
        raise ValueError("Invalid PUBLIC_BASE_URL authority.")
    if parsed.query or parsed.fragment:
        raise ValueError("PUBLIC_BASE_URL must not contain query or fragment.")
    return cleaned


def _http_client() -> httpx.AsyncClient:
    loop = asyncio.get_running_loop()
    client = _HTTP_CLIENTS.get(loop)
    if client is None or client.is_closed:
        client = httpx.AsyncClient(timeout=15.0)
        _HTTP_CLIENTS[loop] = client
    return client


async def close_http_client() -> None:
    loop = asyncio.get_running_loop()
    client = _HTTP_CLIENTS.pop(loop, None)
    if client is not None and not client.is_closed:
        await client.aclose()


def _get_access_token() -> str:
    global _CREDS, _TOKEN_REQUEST
    with _CRED_LOCK:
        if _CREDS is None:
            creds, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
            _CREDS = creds
        if _TOKEN_REQUEST is None:
            _TOKEN_REQUEST = google_auth_requests.Request()
        if not _CREDS.valid or not _CREDS.token:
            _CREDS.refresh(_TOKEN_REQUEST)
        tok = _CREDS.token
        if not isinstance(tok, str) or not tok:
            raise RuntimeError("Failed to obtain Google Cloud access token for Cloud Tasks.")
        return tok


async def enqueue_inbound(inb: Inbound, *, client: httpx.AsyncClient | None = None) -> dict:
    """Enqueue an Inbound message onto Cloud Tasks targeting POST /tasks/process with OIDC auth."""
    project = _validate_segment(os.environ.get("GOOGLE_CLOUD_PROJECT", ""), "GOOGLE_CLOUD_PROJECT")
    raw_loc = os.environ.get("CLOUD_TASKS_LOCATION") or os.environ.get("GOOGLE_CLOUD_LOCATION") or ""
    location = _validate_segment(raw_loc, "CLOUD_TASKS_LOCATION")
    queue = _validate_segment(os.environ.get("CLOUD_TASKS_QUEUE", ""), "CLOUD_TASKS_QUEUE")

    tasks_sa = os.environ.get("TASKS_SA_EMAIL", "").strip()
    if not tasks_sa or "@" not in tasks_sa or any(ch.isspace() or ord(ch) < 0x20 for ch in tasks_sa):
        raise ValueError("TASKS_SA_EMAIL must be a valid service account email.")

    public_base = _validate_public_base(os.environ.get("PUBLIC_BASE_URL", ""))

    headers: dict[str, str] = {"Content-Type": "application/json"}
    if os.environ.get("TASKS_INCLUDE_API_KEY", "").strip().lower() == "true":
        api_key = os.environ.get("INTERNAL_API_KEY", "").strip()
        if not api_key:
            raise ValueError("TASKS_INCLUDE_API_KEY=true requires INTERNAL_API_KEY.")
        headers["X-Api-Key"] = api_key

    body_bytes = json.dumps(inb.model_dump(mode="json"), separators=(",", ":")).encode("utf-8")
    task: dict[str, Any] = {
        "httpRequest": {
            "httpMethod": "POST",
            "url": f"{public_base}/tasks/process",
            "headers": headers,
            "body": base64.b64encode(body_bytes).decode("ascii"),
            "oidcToken": {
                "serviceAccountEmail": tasks_sa,
                "audience": public_base,
            },
        }
    }

    ext_id = inb.external_id.strip() if isinstance(inb.external_id, str) else ""
    task_name: str | None = None
    if ext_id:
        dedupe_key = f"{inb.channel}:{inb.user_id}:{ext_id}"
        digest = hashlib.sha256(dedupe_key.encode("utf-8")).hexdigest()[:32]
        task_name = f"projects/{project}/locations/{location}/queues/{queue}/tasks/inb-{digest}"
        task["name"] = task_name

    token = await asyncio.to_thread(_get_access_token)
    http = client or _http_client()
    endpoint = f"https://cloudtasks.googleapis.com/v2/projects/{project}/locations/{location}/queues/{queue}/tasks"
    resp = await http.post(
        endpoint,
        headers={"Authorization": f"Bearer {token}"},
        json={"task": task},
        timeout=15.0,
    )
    if resp.status_code == 409:
        return {"enqueued": False, "duplicate": True, "name": task_name}
    resp.raise_for_status()
    data = resp.json() if resp.content else {}
    returned_name = data.get("name", task_name) if isinstance(data, dict) else task_name
    return {"enqueued": True, "duplicate": False, "name": returned_name}
