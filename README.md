# lifeadmin - multi-agent backend on Google ADK 2

> [!WARNING]
> **Prototype status: hardened core and worker, single-instance core until remote `webnav`.** Durability, browser isolation, Cloud Tasks dispatch, Firestore indexes, and container hardening are implemented, while multi-instance core scaling and several provider/account flows remain open before full live multi-user production:
>
> - **Implemented durability & isolation:**
>   - **Firestore indexes, TTL & transactional task leases:** `firestore.indexes.json` is checked in (7 composite indexes across `memories`, `approvals`, `receipts`, `tasks`, and `vendor_threads`) and deployed by `deploy_production.sh`, which also enables Firestore TTL on `browser_profile_leases.expires_at`. `/scheduler/tick` claims tasks via `lease_due_tasks` / `release_task_lease` (`_SCHEDULER_LEASE_SECONDS=300`) and executes them with bounded concurrency (`_SCHEDULER_MAX_CONCURRENCY=5`). `delete_user_data()` revokes Google OAuth tokens (best-effort), purges `memories`, `standing_rules`, `approvals`, `receipts`, `spend_daily`, `tasks`, `costs`, `messages`, `vendor_threads`, and `users/{user_id}`, and writes a hashed `deletions` audit record.
>   - **Cloud Tasks dispatch & hardened channel ingestion:** `app/harness/tasks_queue.py` dispatches inbound webhooks and `/voice/status` turns to OIDC-verified `POST /tasks/process` (`ASYNC_DISPATCH_MODE=cloud_tasks` on Cloud Run / `deploy_production.sh`; `inline` in `deploy.sh` and local dev). `Email.parse` fails closed (`sender_verified=False` unless `EMAIL_VERIFIED_DOMAINS`, SPF, DKIM, and `envelope.from` all pass), validates single `From` addresses via `email.utils.getaddresses`, and caps attachment count/size. Outbound WhatsApp vendor threads persist to `vendor_threads` (`record_vendor_thread` / `lookup_vendor_thread_owner`).
>   - **Browser worker & egress isolation:** `worker/browser_worker.py` + `worker/security.py` enforce per-`user_id` `asyncio.Lock` + Firestore distributed `browser_profile_leases` (`PROFILE_LOCK_MODE=firestore` on Cloud Run), ephemeral `/tmp/profile-work` tmpfs staging over GCSFuse `/mnt/profiles`, cancel-shielded teardown (`_run_shielded_cleanup`), no-TTL profile quarantine (`_persist_quarantine` cleared via `python -m app.admin unquarantine-profile <user_id> --confirm-writers-stopped`), `CHROMIUM_SECURITY_ARGS` (`disable_non_proxied_udp`, `--host-resolver-rules`, `--disable-quic`), `DnsPinnedProxy` with a dedicated `proxy-dns` thread pool to block DNS-rebinding TOCTOU, `service_workers="block"`, and document/frame WebSocket blocking (`route_web_socket`). In-process `PlaywrightComputer` (`app/tools/computer.py`) applies the same proxy/WebSocket/Chromium controls and runs live `refresh_checkout_state()` before mutating computer actions.
>   - **Runtime context, CLI & packaging:** `app/core.py` builds context off-thread (`ctxmod.build`) and injects it once per turn via `state_delta` (`root_agent` and specialists have `before_agent_callback=None`), propagates `sender_verified`, runs ADK with `RunConfig(tool_thread_pool_config=ToolThreadPoolConfig(max_workers=8))`, includes `mms.twiliocdn.com` in `DEFAULT_ALLOWED_MEDIA_HOSTS`, and validates/falls back on invalid `ZoneInfo` timezones (`context.py`, `memory_tools.py`). `run_scheduled` enforces `kill_switch`, `consented`, `admin_paused`, and `paused`. `places.py` resolves `GOOGLE_PLACES_API_KEY` dynamically per call with HTTP error handling. `app/admin.py` uses `argparse` validation; `Dockerfile` and `worker/Dockerfile` run as non-root UID `10001` (`app`) with pinned deps, separated `requirements-dev.txt`, `.dockerignore`, `.gcloudignore`, MIT `LICENSE`, `SECURITY.md`, and `.github/workflows/ci.yml`.
> - **Remaining gaps before multi-instance / full production:**
>   - **Single-instance core & in-process `webnav`:** `AGENT_ENGINE_ID` (`VertexAiSessionService`) is intentionally blocked (`RuntimeError` in `app/core.py` and rejected in `deploy_production.sh`) while non-serializable `_computer` handles sit in session state and the core `Dockerfile` omits Chromium. Both `deploy.sh` and `deploy_production.sh` default `CORE_MAX_INSTANCES=1` (`InMemorySessionService`) until `webnav` moves onto `lifeadmin-browser-worker`.
>   - **Payments, travel & reconciliation:** `book_flight` charges Stripe immediately (`confirm=True`), fills fallback passenger PII defaults (`Alex Chen`, etc.) when profile fields are missing, and lacks a scheduled `pending_reconciliation` sweeper. `search_flights` falls back to simulated geodesic offers when Duffel is unconfigured/empty/errors (no strict-live flag), does not pass `return_date` to `duffel.search_offers`, books 1 passenger per order, and uses substring matching in `_normalize_airport` (defaulting unknown inputs to `BOS`). `search_ground_travel` is a hardcoded stub; `search_hotels` sends `query` without Duffel Stays `geographic_coordinates` and falls back to synthetic hotels; `book_hotel` and `book_ground_travel` return `unsupported` (unless `ALLOW_SIMULATED_BOOKINGS=true` with safe simulation keys); `pay_on_site` and worker `pay`/`cancel` return `needs_human`; `mint_virtual_card` is disabled (returns an error).
>   - **Channels, onboarding, deletion & least privilege:** `sms` routes to the `WhatsApp` adapter; `Email.parse` reads `text`/`stripped-text` only (HTML-only emails yield empty `body`); SendGrid JSON webhook payloads must fit within Cloud Tasks' 1 MiB limit (and multipart file uploads are rejected with HTTP 400); Dedicated Web Workers are not intercepted by Playwright's `route_web_socket` (though `--host-resolver-rules` and `DnsPinnedProxy` constrain egress); no self-serve Google OAuth or Stripe onboarding route exists yet; `delete_user_data()` does not yet purge GCS browser profiles, `browser_profile_leases`, or remote ADK sessions; `forget_source("gmail")` remains ungated across all 12 agents and `makers` still mounts `INBOX_READ` and `SEND_AS_USER`.

A backend for a personal assistant that finishes errands: doctors, bills, vendors, travel, food, cancellations, inbox, paperwork, standing watches, and drafting. One core, many channels: WhatsApp, iMessage, email, and web/mobile share a channel-agnostic `Inbound -> Outbound` envelope.

Built on **ADK 2.x** (`google-adk==2.17.1`): the coordinator is an `LlmAgent` with **11 `sub_agents`** (10 domain specialists plus `webnav`, defaulting to `gemini-3.5-flash` and `gemini-3.8-flash`), and the approval layer uses ADK 2's built-in **tool confirmation** (`FunctionTool(..., require_confirmation=callable)`) so a gated tool pauses the run and resumes only after explicit `YES <id>` / `NO <id>` confirmation.

```
 WhatsApp (Twilio HMAC) · iMessage (HMAC-SHA256) · Email (Basic Auth) · Web/Mobile (Google OIDC) · Scheduler
                 │  app/auth.py  +  app/channels/adapters.py  ->  Inbound
                 ├── /api/message (synchronous OIDC)
                 └── /webhook/* & /voice/status -> Cloud Tasks (/tasks/process) or inline BackgroundTasks
                 ▼
 core.py   consent · DELETE · admin_paused/STOP/RESUME · YES <id>/NO <id> (transactional)
           10 MiB SSRF-checked attachments (incl. mms.twiliocdn.com) · single-turn state_delta bundle
           RunConfig(tool_thread_pool_config=max_workers=8) · guarded cost log
                 ▼
 coordinator (LlmAgent, gemini-3.5-flash, before_agent_callback=None)
   │   profile · household · memories · standing rules · open tasks · local time · weather
   ├── travel        ├── health        ├── money         ├── vendors      ├── food
   ├── cancellations ├── inbox         ├── paperwork     ├── watches      ├── makers
   └── webnav (gemini-3.8-flash computer-use, serialized + checkout backstop + DnsPinnedProxy)
                 ▼ tools
   FREE:   weather (Open-Meteo) · geocode · places/nearby/travel_time (Google) · gmail read · calendar read
           duffel/hotel/ground search · get_hotel_rates · GoogleSearchTool · browser read · handoff_script · memory/profile · holds & watches
   GATED:  send_email · send_whatsapp · place_call · create_calendar_event · fill_form · pay_on_site · cancel_in_portal
           book_flight · book_ground_travel · book_hotel · set_standing_rule (policy-only confirmation)
                 ▼
   Firestore (firestore.indexes.json): users · memories · standing_rules · approvals · receipts
              spend_daily · tasks · costs · messages · deletions · vendor_threads · browser_profile_leases (TTL) · config
   Cloud Scheduler -> /scheduler/tick (OIDC / X-Api-Key, transactional lease_due_tasks, concurrency=5)
   lifeadmin-browser-worker (IAM + X-Worker-Secret + DnsPinnedProxy + /tmp/profile-work tmpfs over GCSFuse /mnt/profiles)
```

## Use-case coverage

| Family | Specialist | What it can do now | Known gaps |
|---|---|---|---|
| Health & appointments | health | In-network search (Places), shortlist, call (`place_call` with `?task_id=`) or prefill intake (`fill_form` does not auto-submit), file superbills from a photo | Voice bridge (`VOICE_AGENT_URL`); per-site form submit selector |
| Bills & money | money | Read a notice photo, check unpaid items, spot zombie subscriptions; `pay_on_site` returns `needs_human` and `mint_virtual_card` is disabled (`error`) | Per-site worker `pay` flow + manual/card settlement |
| Vendors & negotiation | vendors | Message vendors on WhatsApp (`send_whatsapp`), persist `vendor_threads`, route vendor replies fail-closed with `sender_verified=False`, compare quotes | Twilio WhatsApp credentials |
| Bookings & travel | travel | Duffel Air v2 flight search/order (`book_flight` validates offer ID + test/live parity, auto-refunds deterministic failures), calendar events; `book_hotel`/`book_ground_travel` fail closed (`unsupported`) | Manual Stripe capture, required passenger PII, `pending_reconciliation` sweeper, strict-live search flag, `return_date` & multi-pax Duffel orders, Stays `geographic_coordinates`, real ground search |
| Food & groceries | food | Reads pages / prefills labeled forms via remote browser worker timed to calendar and travel time | Per-site submit flows |
| Cancellations | cancellations | Find deadlines in email, `cancel_in_portal` (worker returns `needs_human`), watch for refund | Per-site worker `cancel` flow |
| Email, messages, calendar | inbox | Digest, conflicts, CRLF-hardened replies; query + post-read OTP/2FA/reset blocking; nonce-wrapped fields via `guard.wrap`; `Email.parse` defaults `sender_verified=False` | HTML-only emails return empty `body`; SendGrid JSON vs Cloud Tasks 1 MiB / multipart limit |
| Government & paperwork | paperwork | Read a form/letter photo, prefill labeled fields (`fill_form` returns `filled_not_submitted`) | Per-site submit selectors |
| Standing watches | watches | Polls holds/watches every 5 minutes via `/scheduler/tick` with transactional `lease_due_tasks` and bounded concurrency (5) | - |
| Making things | makers | Drafts dispute letters, scripts, packets (still mounts `INBOX_READ` and `SEND_AS_USER`) | Remove `INBOX_READ` / `SEND_AS_USER` least-privilege split |
| Long-tail sites with no API | webnav | Drives Chromium via Gemini 3.8 computer-use (`READ_ONLY_COMPUTER_ACTIONS` allowlist + live `refresh_checkout_state()` backstop + `DnsPinnedProxy`) | Move to remote browser worker and unblock `AGENT_ENGINE_ID` |

Context APIs for personalisation: **Open-Meteo** weather and geocoding (free), **Google Places (New)** for nearby providers, **Google Routes** for travel time, and local time from profile timezone (validated via `ZoneInfo` with safe `America/New_York` fallback). `context.build()` fetches up to 30 memories from Firestore off-thread and `context.render()` injects the first 15 into instructions.

## Security & harness controls

- **Approval gating (`app/harness/approvals.py`, `app/core.py`):**
  - `set_standing_rule` requires explicit user confirmation (`policy_only_confirmation`, never auto-approved); `_matches_standing_rule` requires exact `action_label` match, plus a strictly positive `max_amount` for `MONEY_KINDS` (`pay`, `book`, `buy`, `subscribe`; send/call rules may omit `max_amount`).
  - `describe_for_user` renders all sensitive fields (`summary`, `total`/`amount`, `currency`, `recipient`, `subject`, `url`, `fields`, `text`, `goal`), appends `Approval ID: <aid>`, and redacts PAN-like digit sequences (`mask_pan_text`).
  - Approval resumes require explicit `YES <id>` or `NO <id>`, verified transactionally via `state.resolve_approval_atomic` (`pending -> resolving/declining -> approved/declined/pending/approved_uncertain`); `state.pending_approval` normalizes naive timestamps to UTC and expires via `resolve_approval_atomic`.
- **Daily spend protection (`app/harness/state.py`, `app/harness/approvals.py`):**
  - `MONEY_KINDS` transactions reserve funds atomically in `spend_daily/{user_id}_{yyyy-mm-dd}` using exact `Decimal` math (`reserve_spend` / `commit_spend` / `release_spend`), converting non-USD currencies fail-closed via `FX_RATES_TO_USD` (including when seeding `spent_today()` from `receipts`).
  - `_finalize_spend` releases on deterministic errors/simulations and commits on confirmed orders or `pending_reconciliation` (with `_safe_write_receipt` guarding post-charge receipt writes).
- **Prompt injection, runtime state & sender isolation (`app/harness/guard.py`, `app/core.py`, `app/main.py`):**
  - `guard.wrap` delimits external data with per-call random hex nonces (`[content from ...; nonce=...]` ... `[/content nonce=...]`) and sanitizes source labels against control/delimiter injection.
  - `core._run_with_tracker` builds the context bundle once per turn off-thread, injects it via initial session state or `EventActions(state_delta=...)` (including `sender_verified`), and runs ADK with `RunConfig(tool_thread_pool_config=ToolThreadPoolConfig(max_workers=8))`.
  - Unverified senders (`sender_verified=False`, including vendor WhatsApp replies, unverified emails, and `/voice/status`) cannot trigger consent prompts, `DELETE`/`STOP`/`RESUME`/`AGREE`/`YES`/`NO` commands, or paused/unconsented turns, and always reply to `_preferred_channel(user)`.
  - `run_scheduled` skips turns when `kill_switch` is active or when the user is unconsented, `paused`, or `admin_paused`, and closes orphaned tasks.
  - `/voice/status` sets `wrap_text=False` with `sender_verified=False` so `CALL ENDED` wraps untrusted transcript text once without breaking `coordinator` routing, and `place_call` passes `?task_id=<tid>` so transactional `claim_call_task` and `activate_call_task` close fast-failing calls cleanly without reopening completed tasks.
  - Attachment downloads enforce HTTPS + `ALLOWED_MEDIA_HOSTS` (default: `api.twilio.com`, `media.twiliocdn.com`, `mms.twiliocdn.com`), redirect validation via `app/harness/url_guard.py`, and a 10 MiB streaming cap.
- **Ingress, async queue & worker auth (`app/auth.py`, `app/harness/tasks_queue.py`, `worker/security.py`, `worker/browser_worker.py`):**
  - `/api/message` requires `Authorization: Bearer <Google OIDC JWT>` verified against `OIDC_AUDIENCES` and maps identity strictly via Firestore `oidc_sub` (`find_user_by_oidc_sub`).
  - `/webhook/whatsapp` and `/voice/status` verify `X-Twilio-Signature` against canonical `PUBLIC_BASE_URL`; `/webhook/imessage` verifies `X-Signature` HMAC-SHA256; `/webhook/email` verifies HTTP Basic Auth (`EMAIL_WEBHOOK_TOKEN`); `/tasks/process` verifies Cloud Tasks OIDC (`TASKS_SA_EMAIL`, plus optional `TASKS_ALLOW_INTERNAL_API_KEY`); `/scheduler/tick` verifies `INTERNAL_API_KEY` or Cloud Scheduler OIDC (`SCHEDULER_SA_EMAIL`). All fail closed when unconfigured.
  - `lifeadmin-browser-worker` requires `X-Worker-Secret` + Cloud Run IAM (`--no-allow-unauthenticated`), enforces per-user `asyncio.Lock` + Firestore distributed `browser_profile_leases` (`PROFILE_LOCK_MODE=firestore` on Cloud Run), stages profiles through `/tmp/profile-work` tmpfs over GCSFuse `/mnt/profiles`, uses cancel-shielded browser shutdown (`_run_shielded_cleanup`) with no-TTL quarantine (`_persist_quarantine`), validates profile paths strictly within `PROFILE_DIR`, pins outbound connections through `DnsPinnedProxy` (dedicated `proxy-dns` thread pool) with `CHROMIUM_SECURITY_ARGS`, blocks service workers and document/frame WebSockets (`make_websocket_guard`, noting the Dedicated Web Worker caveat), and runs with `WORKER_CONCURRENCY=1`.
- **Google Workspace, Places & Payments safety (`app/tools/google_workspace.py`, `app/tools/places.py`, `app/tools/payments.py`, `app/tools/travel.py`):**
  - `send_email` rejects CRLF/control characters and multi-recipient headers; `search_email` and `read_email` strip/block OTP, 2FA, magic-link, and password-reset messages across query, subject, snippet, and decoded HTML/multipart bodies.
  - `places.py` reads `GOOGLE_PLACES_API_KEY` dynamically per call (ignoring placeholder values) and converts `httpx.HTTPError` / status failures into structured error dicts.
  - `book_hotel` and `book_ground_travel` fail closed (`status="unsupported"` unless `ALLOW_SIMULATED_BOOKINGS=true` with safe simulation keys); `payments.mint_virtual_card` is disabled (`error`); `browser.pay_on_site` and worker `pay`/`cancel` return `outcome="needs_human"`; `payments._to_minor_units` uses exact `Decimal` ISO-4217 currency scaling; live `book_flight` rejects malformed `offer_id` and mismatched Stripe/Duffel test-vs-live credentials before charging.

## Run & Deploy

```bash
pip install -r requirements.txt -r requirements-dev.txt && cp .env.example .env
pytest -q
python -m app.admin enroll u_sam "Sam" whatsapp=+16175550100 email=sam@example.com
python -m app.admin link-oidc u_sam "<google-oidc-sub>"
uvicorn app.main:app --port 8080

# Call /api/message with a valid Google OIDC Bearer token whose `sub` is linked via `admin link-oidc`:
curl -X POST http://localhost:8080/api/message \
     -H "Authorization: Bearer $OIDC_ID_TOKEN" \
     -H 'Content-Type: application/json' \
     -d '{"text":"agree"}'
```

- **Production deploy (`bash deploy_production.sh`):** Rejects non-empty `AGENT_ENGINE_ID` while in-process `webnav` is active, deploys Firestore composite indexes from `firestore.indexes.json` and enables Firestore TTL on `browser_profile_leases.expires_at`, provisions the Cloud Tasks queue (`lifeadmin-webhook-queue`, `ASYNC_DISPATCH_MODE=cloud_tasks`), deploys `lifeadmin-browser-worker` (`--no-allow-unauthenticated`, Gen2, UID `10001`, GCSFuse `/mnt/profiles` + `/tmp/profile-work` staging, `PROFILE_LOCK_MODE=firestore`, `WORKER_CONCURRENCY=1`), deploys `lifeadmin-core` (UID `10001`, default `CORE_MAX_INSTANCES=1`, optional `places-key` and channel secrets, configurable `CORE_ALLOW_UNAUTHENTICATED=true|false`), and configures Cloud Scheduler (`*/5 * * * *`).
- **Local / single-service dev (`bash deploy.sh`):** Minimal single-service Cloud Run helper (`ASYNC_DISPATCH_MODE=inline`, single-instance default `CORE_MAX_INSTANCES=1`, `--no-cpu-throttling`, Secret Manager scheduler key); use `deploy_production.sh` for Cloud Tasks, two-service worker auth, and profile mounts.
- **Browser worker locally:** `uvicorn worker.browser_worker:app --port 9090` (with `playwright install chromium` and `WORKER_SHARED_SECRET`), then set `BROWSER_WORKER_URL=http://127.0.0.1:9090` and `ALLOW_INSECURE_WORKER_HTTP=true` for loopback HTTP development only.
- **Operator quarantine recovery:** After confirming all writers for a quarantined profile have stopped, clear the no-TTL lease marker via `python -m app.admin unquarantine-profile <user_id> --confirm-writers-stopped`.

## Layout

```
.dockerignore / .gcloudignore
.github/workflows/ci.yml   pytest, ruff, mypy, and bash syntax checks on push/PR to main
Dockerfile                 Non-root (UID 10001) core container (omits Chromium)
LICENSE                    MIT License
SECURITY.md                Vulnerability disclosure, trust boundaries, and operator checklist
deploy.sh                  Single-service dev Cloud Run deploy (inline dispatch, CORE_MAX_INSTANCES=1)
deploy_production.sh       Hardened two-service prod deploy (indexes, TTL, Cloud Tasks, worker mount, CORE_MAX_INSTANCES=1)
firestore.indexes.json     7 composite indexes (memories, approvals, receipts, tasks, vendor_threads)
requirements.txt           Pinned runtime dependencies
requirements-dev.txt       Dev/CI tooling (pytest, ruff, mypy)
app/
  main.py                  FastAPI webhooks (/webhook/*, /voice/status), /tasks/process, /api/message (OIDC), /scheduler/tick
  auth.py                  Fail-closed Google OIDC, Twilio HMAC, Basic Auth, Cloud Tasks & Scheduler token verification
  admin.py                 argparse operator CLI (enroll, link-oidc, cap, pause/resume, kill, unquarantine-profile, stats)
  core.py                  Envelope -> state_delta context -> RunConfig turn -> Outbound; YES/NO resume; 10 MiB media SSRF/size caps
  envelope.py              Inbound / Outbound Pydantic schemas
  channels/adapters.py     WhatsApp, iMessage, Email (SPF/DKIM fail-closed), Web adapters + durable vendor_threads attribution
  agents/root.py           coordinator (before_agent_callback=None)
  agents/specialists.py    10 domain specialists
  agents/shared.py         toolsets, house rules, Gemini 3.5/3.8 defaults
  agents/webnav.py         Gemini computer-use agent + serialized checkout backstop + decline stub
  harness/approvals.py     Three-tier gate, transactional spend reservations, PAN redaction, TurnTracker
  harness/guard.py         Per-call nonce wrapping, injection detection, sender scoring
  harness/context.py       Per-turn context bundle with ZoneInfo validation/fallback (weather, time, rules, tasks, memories)
  harness/state.py         Firestore state, transactional approvals/spend_daily/due_tasks/call tasks, vendor_threads, delete_user_data
  harness/tasks_queue.py   Cloud Tasks REST v2 enqueue helper + inline/cloud_tasks dispatch_mode
  harness/url_guard.py     Public HTTP/HTTPS/WS URL + DnsPinnedProxy SSRF policy re-exported from worker/security.py
  tools/                   weather, places, google_workspace, messaging, browser, payments, travel, duffel, computer, memory_tools, tasks
worker/
  browser_worker.py        Cloud Run Playwright worker (per-user lock, Firestore leases, tmpfs staging, cancel-shielded close, quarantine)
  security.py              Worker secret verification, safe profile path resolution, DnsPinnedProxy, WebSocket & route guards
  Dockerfile               Non-root (UID 10001) Playwright Chromium container
  requirements.txt         Pinned worker dependencies
scripts/
  chat.py, e2e_verify.py   Interactive CLI and E2E verification harness (OIDC + X-Worker-Secret + X-Serverless-Authorization)
tests/                     22 test_*.py modules + conftest.py (458 tests)
```
