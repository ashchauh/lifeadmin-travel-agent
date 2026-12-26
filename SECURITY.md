# Security Policy

## Supported Versions

Security fixes are maintained on the `main` branch.

| Branch | Supported |
|---|---|
| `main` | Yes |

## Reporting a Vulnerability

Please report security vulnerabilities privately rather than opening a public GitHub issue:

- Use **GitHub Security Advisories** (**Security -> Advisories -> Report a vulnerability** in this repository), or contact the repository maintainer privately via GitHub.
- **Never** post live credentials, tokens, private keys, or unpatched exploit details in public issues, pull requests, or discussions.

When reporting an issue, include:

- A clear description of the vulnerability and affected files or endpoints.
- Steps to reproduce or a minimal proof of concept.
- Potential impact and any suggested remediation if known.

## Trust Boundaries

This repository enforces the following security boundaries in code:

- **Fail-closed inbound authentication (`app/auth.py`, `app/main.py`, `app/channels/adapters.py`):**
  - `/api/message` requires a verified Google OIDC Bearer token matched against `OIDC_AUDIENCES` and mapped strictly via Firestore `oidc_sub`.
  - `/webhook/whatsapp` and `/voice/status` require valid `X-Twilio-Signature` HMAC verification against canonical `PUBLIC_BASE_URL`.
  - `/webhook/imessage` requires `X-Signature` HMAC-SHA256 verification.
  - `/webhook/email` requires HTTP Basic Auth (`EMAIL_WEBHOOK_TOKEN`), and inbound email messages fail closed as `sender_verified=False` unless `EMAIL_VERIFIED_DOMAINS`, SPF, DKIM, and envelope checks all pass.
  - `/tasks/process` and `/scheduler/tick` enforce Cloud Tasks / Cloud Scheduler OIDC service-account verification (with fail-closed `X-Api-Key` policy controls).
- **Transactional spend caps & explicit human approvals (`app/harness/approvals.py`, `app/harness/state.py`, `app/core.py`):**
  - Money-spending, external messaging/calling, and credential-touching tools are gated via ADK tool confirmation and require explicit `YES <id>` / `NO <id>` human replies resolved transactionally in Firestore.
  - Daily spend caps use exact `Decimal` reservations (`spend_daily`) before side effects execute and fail closed on missing or unconfigured currency rates.
- **Browser worker SSRF & profile isolation (`worker/browser_worker.py`, `worker/security.py`):**
  - Requests to `lifeadmin-browser-worker` require Cloud Run IAM and `X-Worker-Secret`.
  - Outbound browser traffic is pinned through `DnsPinnedProxy` (`--host-resolver-rules`, `--disable-quic`, `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`) to prevent DNS-rebinding TOCTOU and non-proxied UDP/WebRTC leaks, with WebSocket document/frame requests denied and per-user profiles staged in isolated temporary directories under `PROFILE_STAGE_DIR`.
- **Non-bypassable human confirmation, CAPTCHA, and OTP policies:**
  - The browser worker returns `needs_human` on CAPTCHAs, OTP prompts, and password resets instead of attempting automated bypasses.
  - Email search/read tools block and strip OTP, 2FA, magic-link, and password-reset messages from model context.

## Operator Hardening Checklist

- Store production credentials in **Google Cloud Secret Manager** rather than `.env` files or git history.
- Deploy production environments using `deploy_production.sh` (separate core and authenticated browser worker services, Cloud Tasks dispatch, GCSFuse profile storage, and Firestore leases).
- Keep `CORE_MAX_INSTANCES=1` while `InMemorySessionService` is active.
- Keep `AGENT_ENGINE_ID` unset until `webnav` is migrated off the core process onto the remote browser worker.
- Leave `ALLOW_SIMULATED_PAYMENTS=false` and `ALLOW_SIMULATED_BOOKINGS=false` whenever live Stripe or Duffel keys are configured.
- Keep `ALLOW_LOCAL_WEBHOOK_URL=false` and `ALLOW_INSECURE_WORKER_HTTP=false` outside local loopback development.
