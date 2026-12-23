#!/usr/bin/env python3
"""Interactive Terminal Chat Client for Deployed LifeAdmin Agent on Cloud Run.

Authentication:
- Pass an end-user Google OIDC JWT via `OIDC_ID_TOKEN`, or impersonate a service account
  via `OIDC_IMPERSONATE_SA` + `OIDC_AUDIENCE` (`gcloud auth print-identity-token`).
  Note: User-account `gcloud auth print-identity-token` hardcodes
  `aud=32555940559.apps.googleusercontent.com`; never add that client ID to production
  `OIDC_AUDIENCES`.
- If a GCP org policy forces `--no-allow-unauthenticated` on `lifeadmin-core`, pass the
  Cloud Run IAM identity token in `CLOUD_RUN_IAM_TOKEN` (sent as `X-Serverless-Authorization`)
  and the end-user OIDC JWT in `OIDC_ID_TOKEN` (sent as `Authorization`).
"""
import os
import shutil
import subprocess
import sys
import urllib.parse

import httpx

CORE_URL = os.environ.get("LIFEADMIN_CORE_URL", "http://localhost:8080").rstrip("/")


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
) -> str:
    """Fetch a Google OIDC ID token for an HTTPS Cloud Run / App Engine URL."""
    url = (target_url if target_url is not None else CORE_URL).strip()
    if not _is_cloud_run_https(url):
        return ""
    gcloud_bin = shutil.which("gcloud") or os.path.expanduser("~/google-cloud-sdk/bin/gcloud")
    if not os.path.exists(gcloud_bin) and not shutil.which("gcloud"):
        return ""
    cmd = [gcloud_bin, "auth", "print-identity-token"]
    sa = (impersonate_sa if impersonate_sa is not None else os.environ.get("OIDC_IMPERSONATE_SA", "")).strip()
    aud = (audience if audience is not None else os.environ.get("OIDC_AUDIENCE", "")).strip()
    if sa:
        cmd.append(f"--impersonate-service-account={sa}")
    if aud:
        cmd.append(f"--audiences={aud}")
    try:
        res = subprocess.run(cmd, check=True, capture_output=True, text=True)
        return res.stdout.strip()
    except subprocess.CalledProcessError as exc:
        err_msg = (exc.stderr or str(exc)).strip()
        if err_msg:
            print(f"[gcloud identity token error]: {err_msg}", file=sys.stderr)
        return ""
    except OSError as exc:
        print(f"[gcloud identity token error]: {exc}", file=sys.stderr)
        return ""


def build_headers(token: str, iam_token: str = "") -> dict[str, str]:
    """Build /api/message headers, omitting empty Authorization / X-Serverless-Authorization."""
    headers = {"Content-Type": "application/json"}
    if token.strip():
        headers["Authorization"] = f"Bearer {token.strip()}"
    if iam_token.strip():
        headers["X-Serverless-Authorization"] = f"Bearer {iam_token.strip()}"
    return headers


def _resolve_auth_tokens(core_url: str) -> tuple[str, str]:
    oidc_token = os.environ.get("OIDC_ID_TOKEN", "").strip() or get_identity_token(core_url)
    iam_token = os.environ.get("CLOUD_RUN_IAM_TOKEN", "").strip()
    return oidc_token, iam_token


def main():
    core_url = os.environ.get("LIFEADMIN_CORE_URL", CORE_URL).rstrip("/")
    print("=" * 65)
    print(" LifeAdmin Interactive Chat Client")
    print(f" Target Service: {core_url}")
    print(" Type 'quit' or 'exit' to stop.")
    print("=" * 65)

    token, iam_token = _resolve_auth_tokens(core_url)
    headers = build_headers(token, iam_token)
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
                f"{core_url}/api/message",
                headers=headers,
                json={"text": text},
            )

            if response.status_code in (401, 403):
                token, iam_token = _resolve_auth_tokens(core_url)
                headers = build_headers(token, iam_token)
                response = client.post(
                    f"{core_url}/api/message",
                    headers=headers,
                    json={"text": text},
                )

            if response.status_code != 200:
                print(f"[Error {response.status_code}]: {response.text}")
                continue

            data = response.json()
            replies = data.get("replies", [])
            for r in replies:
                kind = r.get("kind", "reply")
                body = r.get("text", "")
                if kind == "approval_request":
                    aid = r.get("approval_id") or "<id>"
                    print(f"\n[APPROVAL REQUIRED]:\n{body}")
                    print(f"-> Reply YES {aid} to approve, or NO {aid} to decline.")
                else:
                    print(f"\nAgent: {body}")

        except (KeyboardInterrupt, EOFError):
            print("\nExiting chat.")
            break
        except Exception as err:
            print(f"\n[Error]: {err}")


if __name__ == "__main__":
    main()
