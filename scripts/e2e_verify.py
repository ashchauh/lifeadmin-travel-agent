#!/usr/bin/env python3
"""Automated E2E Test Suite for Deployed LifeAdmin Stack on Google Cloud."""
import os
import shutil
import subprocess
import sys
import httpx

CORE_URL = os.environ.get("LIFEADMIN_CORE_URL", "http://localhost:8080")
WORKER_URL = os.environ.get("LIFEADMIN_WORKER_URL", "http://localhost:9090")
INTERNAL_KEY = os.environ.get("INTERNAL_API_KEY", "change-me")
USER_ID = os.environ.get("TEST_USER_ID", "u_demo")


def get_token():
    """Retrieve ID token if running against Cloud Run, or empty string if local."""
    if "run.app" not in CORE_URL and "appspot.com" not in CORE_URL:
        return ""
    gcloud = shutil.which("gcloud") or os.path.expanduser("~/google-cloud-sdk/bin/gcloud")
    if not os.path.exists(gcloud) and not shutil.which("gcloud"):
        return ""
    try:
        res = subprocess.run([gcloud, "auth", "print-identity-token"], check=True, capture_output=True, text=True)
        return res.stdout.strip()
    except Exception:
        return ""


def run_tests():
    print("=" * 70)
    print("  Running LifeAdmin End-to-End Cloud Verification Suite")
    print("=" * 70)

    token = get_token()
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    client = httpx.Client(timeout=45.0)

    # Test 1: Core Root / Info
    print("\n[TEST 1] LifeAdmin Core Diagnostic Endpoint (GET /)...")
    r = client.get(f"{CORE_URL}/", headers=headers)
    assert r.status_code == 200, f"Failed GET /: {r.status_code} {r.text}"
    print(f"  -> PASS: Service: {r.json().get('service')} (version {r.json().get('version')})")

    # Test 2: Browser Worker Diagnostic Endpoint
    print("\n[TEST 2] Browser Worker Diagnostic Endpoint (GET /)...")
    r = client.get(f"{WORKER_URL}/", headers=headers)
    assert r.status_code == 200, f"Failed Worker GET /: {r.status_code} {r.text}"
    print(f"  -> PASS: Service: {r.json().get('service')}")

    # Test 3: Playwright Scraping Run on Browser Worker
    print("\n[TEST 3] Browser Worker Headless Chromium Automation (POST /run)...")
    r = client.post(
        f"{WORKER_URL}/run",
        headers=headers,
        json={"user_id": USER_ID, "action": "read", "url": "https://example.com"}
    )
    assert r.status_code == 200, f"Failed Worker /run: {r.status_code} {r.text}"
    data = r.json()
    assert data.get("outcome") == "done", f"Unexpected outcome: {data}"
    print(f"  -> PASS: Headless Chromium rendered DOM and extracted {len(data.get('text', ''))} characters.")

    # Test 4: Conversational Agent Free Tool Turn (Weather / Research)
    print("\n[TEST 4] Agent Conversational Orchestration & Tool Execution (POST /api/message)...")
    core_headers = {**headers, "X-User-Id": USER_ID, "X-Api-Key": INTERNAL_KEY}
    r = client.post(
        f"{CORE_URL}/api/message",
        headers=core_headers,
        json={"text": "What is the current temperature in Austin, TX?"}
    )
    assert r.status_code == 200, f"Failed Core /api/message: {r.status_code} {r.text}"
    replies = r.json().get("replies", [])
    assert len(replies) > 0, "No replies received from agent"
    reply_text = replies[0].get("text", "")
    print(f"  -> PASS: Agent Responded: \"{reply_text[:120]}...\"")

    print("\n" + "=" * 70)
    print("  ALL E2E VERIFICATION TESTS PASSED SUCCESSFULLY (4/4)")
    print("=" * 70)


if __name__ == "__main__":
    run_tests()
