#!/usr/bin/env python3
"""Interactive Terminal Chat Client for Deployed LifeAdmin Agent on Cloud Run."""
import os
import shutil
import subprocess
import sys
import httpx

CORE_URL = os.environ.get("LIFEADMIN_CORE_URL", "http://localhost:8080")
INTERNAL_KEY = os.environ.get("INTERNAL_API_KEY", "change-me")
USER_ID = os.environ.get("TEST_USER_ID", "u_demo")


def get_identity_token() -> str:
    """Fetch an authorized Google OIDC ID token via gcloud CLI if connecting to Cloud Run."""
    if "run.app" not in CORE_URL and "appspot.com" not in CORE_URL:
        return ""
    gcloud_bin = shutil.which("gcloud") or os.path.expanduser("~/google-cloud-sdk/bin/gcloud")
    if not os.path.exists(gcloud_bin) and not shutil.which("gcloud"):
        return ""
    try:
        res = subprocess.run([gcloud_bin, "auth", "print-identity-token"], check=True, capture_output=True, text=True)
        return res.stdout.strip()
    except Exception:
        return ""


def main():
    print("=" * 65)
    print(" LifeAdmin Interactive Chat Client")
    print(f" Target Service: {CORE_URL}")
    print(f" Active User:    {USER_ID}")
    print(" Type 'quit' or 'exit' to stop.")
    print("=" * 65)

    token = get_identity_token()

    headers = {
        "Content-Type": "application/json",
        "X-User-Id": USER_ID,
        "X-Api-Key": INTERNAL_KEY
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    client = httpx.Client(timeout=60.0)

    while True:
        try:
            text = input("\nYou: ").strip()
            if not text:
                continue
            if text.lower() in ("exit", "quit"):
                print("\nGoodbye!")
                break

            response = client.post(
                f"{CORE_URL}/api/message",
                headers=headers,
                json={"text": text}
            )

            if response.status_code in (401, 403):
                token = get_identity_token()
                headers["Authorization"] = f"Bearer {token}"
                response = client.post(
                    f"{CORE_URL}/api/message",
                    headers=headers,
                    json={"text": text}
                )

            if response.status_code != 200:
                print(f"[Error {response.status_code}]: {response.text}")
                continue

            data = response.json()
            replies = data.get("replies", [])
            for r in replies:
                kind = r.get("kind", "reply")
                body = r.get("text", "")
                if kind == "approval":
                    print(f"\n[APPROVAL REQUIRED]:\n{body}")
                    print("-> Reply YES to approve, or NO to cancel.")
                else:
                    print(f"\nAgent: {body}")

        except KeyboardInterrupt:
            print("\nExiting chat.")
            break
        except Exception as err:
            print(f"\n[Error]: {err}")


if __name__ == "__main__":
    main()
