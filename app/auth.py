"""Fail-closed HTTP authentication and webhook signature verification helpers."""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import os
import threading
import urllib.parse
from collections.abc import Sequence

import requests
from cachecontrol import CacheControl
from fastapi import HTTPException, Request
from google.auth import exceptions as google_auth_exceptions
from google.auth.transport import requests as google_requests
from google.oauth2 import id_token

_OIDC_LOCK = threading.Lock()
_OIDC_REQUEST: google_requests.Request | None = None
_MAX_BASIC_AUTH_B64_LEN = 4096


def _const_eq(a: str, b: str) -> bool:
    """Constant-time string comparison safe for arbitrary Unicode inputs."""
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def _oidc_request() -> google_requests.Request:
    """Return a shared CacheControl-backed requests transport for Google OIDC JWKS caching."""
    global _OIDC_REQUEST
    if _OIDC_REQUEST is None:
        with _OIDC_LOCK:
            if _OIDC_REQUEST is None:
                session = CacheControl(requests.Session())
                _OIDC_REQUEST = google_requests.Request(session=session)
    return _OIDC_REQUEST


def _extract_bearer_token(authorization: str | None) -> str:
    if not isinstance(authorization, str) or not authorization.strip():
        raise HTTPException(status_code=401, detail="Missing Authorization header.")
    parts = authorization.strip().split()
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1]:
        raise HTTPException(status_code=401, detail="Invalid Bearer Authorization header.")
    return parts[1]


def verify_google_oidc(authorization: str | None) -> dict:
    """Verify a Google OIDC JWT from Authorization: Bearer <token> against OIDC_AUDIENCES."""
    raw_auds = os.environ.get("OIDC_AUDIENCES", "")
    allowed = {a.strip() for a in raw_auds.split(",") if a.strip()}
    if not allowed:
        raise HTTPException(status_code=401, detail="OIDC audiences are not configured.")

    token = _extract_bearer_token(authorization)
    try:
        claims = id_token.verify_oauth2_token(
            token,
            _oidc_request(),
            audience=None,
            clock_skew_in_seconds=10,
        )
    except google_auth_exceptions.TransportError as exc:
        raise HTTPException(status_code=503, detail="Unable to verify identity token right now.") from exc
    except (ValueError, google_auth_exceptions.GoogleAuthError, KeyError) as exc:
        raise HTTPException(status_code=401, detail="Invalid identity token.") from exc

    if not isinstance(claims, dict):
        raise HTTPException(status_code=401, detail="Invalid identity token claims.")
    aud = claims.get("aud")
    if not isinstance(aud, str) or aud not in allowed:
        raise HTTPException(status_code=401, detail="Invalid identity token audience.")
    sub = claims.get("sub")
    if not isinstance(sub, str) or not sub.strip():
        raise HTTPException(status_code=401, detail="Missing identity token subject.")
    return claims


def verify_internal_api_key(x_api_key: str | None) -> bool:
    """Fail-closed constant-time comparison against INTERNAL_API_KEY."""
    expected = os.environ.get("INTERNAL_API_KEY", "").strip()
    if not expected or not isinstance(x_api_key, str) or not x_api_key:
        return False
    return _const_eq(x_api_key, expected)


def _verify_service_account_oidc(
    authorization: str | None,
    *,
    expected_sa: str,
    public_base: str,
    label: str,
) -> None:
    """Verify a service-account OIDC JWT against expected_sa, email_verified=True, and aud==public_base."""
    token = _extract_bearer_token(authorization)
    try:
        claims = id_token.verify_oauth2_token(
            token,
            _oidc_request(),
            audience=None,
            clock_skew_in_seconds=10,
        )
    except google_auth_exceptions.TransportError as exc:
        raise HTTPException(status_code=503, detail=f"Unable to verify {label} identity token right now.") from exc
    except (ValueError, google_auth_exceptions.GoogleAuthError, KeyError) as exc:
        raise HTTPException(status_code=401, detail=f"Invalid {label} identity token.") from exc

    if not isinstance(claims, dict):
        raise HTTPException(status_code=401, detail=f"Invalid {label} token claims.")
    email = claims.get("email")
    aud = claims.get("aud")
    if (
        not isinstance(email, str)
        or email.strip().lower() != expected_sa.lower()
        or claims.get("email_verified") is not True
        or not isinstance(aud, str)
        or aud != public_base
    ):
        raise HTTPException(status_code=401, detail=f"Unauthorized {label} identity token.")


def verify_scheduler_auth(x_api_key: str | None, authorization: str | None) -> None:
    """Authorize /scheduler/tick via valid X-Api-Key or verified Cloud Scheduler Google OIDC JWT."""
    if verify_internal_api_key(x_api_key):
        return

    expected_sa = os.environ.get("SCHEDULER_SA_EMAIL", "").strip()
    public_base = os.environ.get("PUBLIC_BASE_URL", "").strip().rstrip("/")
    if not expected_sa or not public_base:
        raise HTTPException(status_code=401, detail="Unauthorized scheduler request.")

    _verify_service_account_oidc(
        authorization,
        expected_sa=expected_sa,
        public_base=public_base,
        label="scheduler",
    )


def verify_tasks_auth(x_api_key: str | None, authorization: str | None) -> None:
    """Authorize /tasks/process via Cloud Tasks OIDC JWT (or X-Api-Key only when explicitly enabled)."""
    if (
        os.environ.get("TASKS_ALLOW_INTERNAL_API_KEY", "").strip().lower() == "true"
        and verify_internal_api_key(x_api_key)
    ):
        return

    expected_sa = os.environ.get("TASKS_SA_EMAIL", "").strip()
    public_base = os.environ.get("PUBLIC_BASE_URL", "").strip().rstrip("/")
    if not expected_sa or not public_base:
        raise HTTPException(status_code=401, detail="Unauthorized tasks request.")

    _verify_service_account_oidc(
        authorization,
        expected_sa=expected_sa,
        public_base=public_base,
        label="tasks",
    )


def build_external_url(request: Request) -> str:
    """Build canonical external request URL from PUBLIC_BASE_URL without trusting X-Forwarded-Host."""
    public_base = os.environ.get("PUBLIC_BASE_URL", "").strip().rstrip("/")
    if public_base:
        parsed = urllib.parse.urlsplit(public_base)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc or parsed.query or parsed.fragment:
            raise HTTPException(status_code=401, detail="Invalid PUBLIC_BASE_URL configuration.")
        url = f"{public_base}{request.url.path}"
        if request.url.query:
            url = f"{url}?{request.url.query}"
        return url

    if os.environ.get("ALLOW_LOCAL_WEBHOOK_URL", "").strip().lower() == "true":
        return str(request.url)

    raise HTTPException(status_code=401, detail="PUBLIC_BASE_URL is not configured.")


def require_twilio_precheck(request: Request, x_twilio_signature: str | None) -> str:
    """Fail closed with 401 before parsing request.form() when Twilio auth or base URL is missing."""
    token = os.environ.get("TWILIO_AUTH_TOKEN", "").strip()
    if not token or not isinstance(x_twilio_signature, str) or not x_twilio_signature.strip():
        raise HTTPException(status_code=401, detail="Missing or unconfigured Twilio signature.")
    return build_external_url(request)


def verify_twilio_signature(
    url: str,
    form_multi_items: Sequence[tuple[str, str]],
    signature: str | None,
) -> bool:
    """Verify X-Twilio-Signature (HMAC-SHA1 base64 over url + sorted POST form (k, v) pairs)."""
    token = os.environ.get("TWILIO_AUTH_TOKEN", "").strip()
    if not token or not isinstance(signature, str) or not signature.strip():
        return False
    payload = url + "".join(f"{k}{v}" for k, v in sorted(set(form_multi_items)))
    digest = hmac.new(token.encode("utf-8"), payload.encode("utf-8"), hashlib.sha1).digest()
    expected = base64.b64encode(digest).decode("ascii")
    return _const_eq(signature.strip(), expected)


def verify_email_webhook(authorization: str | None) -> None:
    """Verify HTTP Basic Auth password against EMAIL_WEBHOOK_TOKEN (fail-closed)."""
    expected = os.environ.get("EMAIL_WEBHOOK_TOKEN", "").strip()
    if not expected or not isinstance(authorization, str) or not authorization.strip():
        raise HTTPException(status_code=401, detail="Unauthorized email webhook.")

    parts = authorization.strip().split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "basic":
        raise HTTPException(status_code=401, detail="Basic authentication required.")

    b64_part = parts[1].strip()
    if not b64_part or len(b64_part) > _MAX_BASIC_AUTH_B64_LEN:
        raise HTTPException(status_code=401, detail="Invalid Basic authorization header.")

    try:
        decoded = base64.b64decode(b64_part, validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError) as exc:
        raise HTTPException(status_code=401, detail="Invalid Basic authorization encoding.") from exc

    if ":" not in decoded:
        raise HTTPException(status_code=401, detail="Malformed Basic credentials.")

    _username, password = decoded.split(":", 1)
    if not _const_eq(password, expected):
        raise HTTPException(status_code=401, detail="Invalid email webhook credentials.")
