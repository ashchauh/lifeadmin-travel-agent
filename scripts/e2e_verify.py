#!/usr/bin/env python3
"""Automated E2E Test Suite for Deployed LifeAdmin Stack on Google Cloud.

Note: User-account `gcloud auth print-identity-token` hardcodes
`aud=32555940559.apps.googleusercontent.com`; never add that client ID to production
`OIDC_AUDIENCES`. Supply `OIDC_ID_TOKEN` (or `OIDC_IMPERSONATE_SA` + `OIDC_AUDIENCE`) for
`/api/message`, `CLOUD_RUN_IAM_TOKEN` if org policy requires `--no-allow-unauthenticated`
on `lifeadmin-core`, and `WORKER_SHARED_SECRET` (or `SKIP_WORKER_DIRECT=true` when the
worker uses `--ingress internal`).
"""
import os
import shutil
import subprocess
import sys
import urllib.parse

import httpx

CORE_URL = os.environ.get("LIFEADMIN_CORE_URL", "http://localhost:8080").rstrip("/")
WORKER_URL = os.environ.get("LIFEADMIN_WORKER_URL", "http://localhost:9090").rstrip("/")
USER_ID = os.environ.get("TEST_USER_ID", "u_demo")


def _is_cloud_run_https(url: str) -> bool:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() != "https" or "\\" in parsed.netloc:
        return False
    host = (parsed.hostname or "").rstrip(".").lower()
    if not host or host.startswith(".") or host in (".run.app", ".appspot.com"):
        return False
    return host.endswith((".run.app", ".appspot.com"))


def get_identity_token(
    target_url: str | None = None,
    *,
    audience: str | None = None,
    impersonate_sa: str | None = None,
    allow_user_fallback: bool = False,
) -> str:
    """Retrieve a Google OIDC identity token for an HTTPS Cloud Run / App Engine URL."""
    url = (target_url if target_url is not None else CORE_URL).strip()
    if not _is_cloud_run_https(url):
        return ""
    gcloud = shutil.which("gcloud") or os.path.expanduser("~/google-cloud-sdk/bin/gcloud")
    if not os.path.exists(gcloud) and not shutil.which("gcloud"):
        return ""
    base_cmd = [gcloud, "auth", "print-identity-token"]
    cmd = list(base_cmd)
    sa = (impersonate_sa if impersonate_sa is not None else os.environ.get("OIDC_IMPERSONATE_SA", "")).strip()
    aud = (audience if audience is not None else "").strip()
    if sa:
        cmd.append(f"--impersonate-service-account={sa}")
    if aud:
        cmd.append(f"--audiences={aud}")
    try:
        res = subprocess.run(cmd, check=True, capture_output=True, text=True)
        return res.stdout.strip()
    except subprocess.CalledProcessError as exc:
        err_msg = (exc.stderr or str(exc)).strip()
        if allow_user_fallback and aud and not sa:
            if err_msg:
                print(f"[gcloud --audiences fallback]: {err_msg}", file=sys.stderr)
            try:
                res_fb = subprocess.run(base_cmd, check=True, capture_output=True, text=True)
                return res_fb.stdout.strip()
            except (subprocess.CalledProcessError, OSError) as fb_exc:
                fb_msg = (getattr(fb_exc, "stderr", None) or str(fb_exc)).strip()
                if fb_msg:
                    print(f"[gcloud identity token error]: {fb_msg}", file=sys.stderr)
                return ""
        if err_msg:
            print(f"[gcloud identity token error]: {err_msg}", file=sys.stderr)
        return ""
    except OSError as exc:
        print(f"[gcloud identity token error]: {exc}", file=sys.stderr)
        return ""


def build_core_headers(oidc_token: str = "", iam_token: str = "") -> dict[str, str]:
    headers = {"Content-Type": "application/json"}
    if oidc_token.strip():
        headers["Authorization"] = f"Bearer {oidc_token.strip()}"
    if iam_token.strip():
        headers["X-Serverless-Authorization"] = f"Bearer {iam_token.strip()}"
    return headers


def build_worker_headers(worker_iam_token: str = "", worker_secret: str = "") -> dict[str, str]:
    headers = {"Content-Type": "application/json"}
    if worker_iam_token.strip():
        headers["X-Serverless-Authorization"] = f"Bearer {worker_iam_token.strip()}"
    if worker_secret.strip():
        headers["X-Worker-Secret"] = worker_secret.strip()
    return headers


def run_tests():
    core_url = os.environ.get("LIFEADMIN_CORE_URL", CORE_URL).rstrip("/")
    worker_url = os.environ.get("LIFEADMIN_WORKER_URL", WORKER_URL).rstrip("/")
    user_id = os.environ.get("TEST_USER_ID", USER_ID)
    skip_worker = os.environ.get("SKIP_WORKER_DIRECT", "").strip().lower() == "true"

    print("=" * 70)
    print("  Running LifeAdmin End-to-End Cloud Verification Suite")
    print("=" * 70)

    oidc_aud = os.environ.get("OIDC_AUDIENCE", "").strip() or None
    core_token = os.environ.get("OIDC_ID_TOKEN", "").strip() or get_identity_token(core_url, audience=oidc_aud)
    core_iam_token = os.environ.get("CLOUD_RUN_IAM_TOKEN", "").strip()
    core_headers = build_core_headers(core_token, core_iam_token)
    client = httpx.Client(timeout=45.0)

    # Test 1: Core Root / Info
    print("\n[TEST 1] LifeAdmin Core Diagnostic Endpoint (GET /)...")
    r = client.get(f"{core_url}/", headers=core_headers)
    assert r.status_code == 200, f"Failed GET /: {r.status_code} {r.text}"
    print(f"  -> PASS: Service: {r.json().get('service')} (version {r.json().get('version')})")

    if skip_worker:
        print("\n[TEST 2-3] Skipping direct worker checks (SKIP_WORKER_DIRECT=true).")
    else:
        worker_token = (
            os.environ.get("WORKER_IAM_TOKEN", "").strip()
            or get_identity_token(worker_url, audience=worker_url, allow_user_fallback=True)
        )
        worker_secret = os.environ.get("WORKER_SHARED_SECRET", "").strip()
        worker_headers = build_worker_headers(worker_token, worker_secret)

        # Test 2: Browser Worker Diagnostic Endpoint
        print("\n[TEST 2] Browser Worker Diagnostic Endpoint (GET /)...")
        r = client.get(f"{worker_url}/", headers=worker_headers)
        assert r.status_code == 200, f"Failed Worker GET /: {r.status_code} {r.text}"
        print(f"  -> PASS: Service: {r.json().get('service')}")

        # Test 3: Playwright Scraping Run on Browser Worker
        print("\n[TEST 3] Browser Worker Headless Chromium Automation (POST /run)...")
        r = client.post(
            f"{worker_url}/run",
            headers=worker_headers,
            json={"user_id": user_id, "action": "read", "url": "https://example.com"},
        )
        assert r.status_code == 200, f"Failed Worker /run: {r.status_code} {r.text}"
        data = r.json()
        assert data.get("outcome") == "done", f"Unexpected outcome: {data}"
        print(f"  -> PASS: Headless Chromium rendered DOM and extracted {len(data.get('text', ''))} characters.")

    # Test 4: Conversational Agent Free Tool Turn (Weather / Research)
    print("\n[TEST 4] Agent Conversational Orchestration & Tool Execution (POST /api/message)...")
    r = client.post(
        f"{core_url}/api/message",
        headers=core_headers,
        json={"text": "What is the current temperature in Austin, TX?"},
    )
    assert r.status_code == 200, f"Failed Core /api/message: {r.status_code} {r.text}"
    replies = r.json().get("replies", [])
    assert len(replies) > 0, "No replies received from agent"
    reply_text = replies[0].get("text", "")
    print(f"  -> PASS: Agent Responded: \"{reply_text[:120]}...\"")

    print("\n" + "=" * 70)
    print("  ALL E2E VERIFICATION TESTS PASSED SUCCESSFULLY")
    print("=" * 70)


if __name__ == "__main__":
    run_tests()
