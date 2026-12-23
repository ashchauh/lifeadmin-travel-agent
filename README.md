# lifeadmin — multi-agent backend on Google ADK 2

> [!CAUTION]
> **Early prototype — not yet production-ready.** Security perimeters, payment stopgaps, webhook verification, and core runtime seams (PRs #2–#10) are hardened, but critical durability, isolation, and feature gaps remain before live multi-user production deployment:
>
> - **Session & async dispatch durability:** `AGENT_ENGINE_ID` defaults to blank (`InMemorySessionService`), `core.py` calls `sess.state.update()` on fetched sessions, and webhooks dispatch via in-process FastAPI `BackgroundTasks` rather than Cloud Tasks. `due_tasks()` has no distributed lease across instances, and `delete_user_data()` does not yet purge `spend_daily`, revoke Google OAuth tokens, or clear ADK/worker sessions.
> - **Browser & `webnav` isolation:** `webnav` still launches Playwright Chromium **in-process** inside `lifeadmin-core` (core `Dockerfile` does not install Chromium, and `_computer` sits in session state, which blocks JSON serialization for `VertexAiSessionService`), `worker/browser_worker.py` `_page()` lacks a per-`user_id` lock, and SSRF route interception in `worker/security.py` / `app/harness/url_guard.py` does not yet intercept WebSockets or prevent DNS-rebinding TOCTOU and cross-origin `route.fulfill` origin drift.
> - **Incomplete providers & payment capture:** `book_hotel`, `book_ground_travel`, and worker `pay`/`cancel` return `unsupported`/`needs_human` stopgaps (virtual card minting is disabled); `search_flights` unconditionally falls back to simulated offers when Duffel is unconfigured, returns empty results, or errors (no strict-live flag exists yet); `book_flight` charges immediately (`confirm=True`) and fills placeholder passenger PII defaults if profile fields are missing, with no scheduled `pending_reconciliation` sweeper yet; `search_ground_travel` is a stub and `search_hotels` needs Duffel Stays `geographic_coordinates`.
> - **Indexes, Docker & least-privilege polish:** No `firestore.indexes.json` is checked in yet, Dockerfiles run as root with unpinned deps, `app/admin.py` lacks `argparse` validation, `forget_source("gmail")` is ungated on all 12 agents, and `makers` still mounts `SEND_AS_USER`.

A backend prototype for an assistant that finishes errands: doctors, bills, vendors, travel, food, cancellations, inbox, paperwork, standing watches, and drafting. One core, many channels: WhatsApp, iMessage, email, web/mobile share a channel-agnostic `Inbound → Outbound` envelope.

Built on **ADK 2.x** (`google-adk>=2.0`): the coordinator is an `LlmAgent` with **11 `sub_agents`** (10 domain specialists plus `webnav`, defaulting to `gemini-3.5-flash` and `gemini-3.8-flash`), and the approval layer uses ADK 2's built-in **tool confirmation** (`FunctionTool(..., require_confirmation=callable)`) so a gated tool pauses the run and resumes only after explicit `YES <id>` / `NO <id>` confirmation.

```
 WhatsApp (Twilio HMAC) · iMessage (HMAC-SHA256) · Email (Basic Auth) · Web/Mobile (Google OIDC) · Scheduler
                 │  app/auth.py  +  app/channels/adapters.py  →  Inbound
                 ▼
 core.py   consent · DELETE · admin_paused/STOP/RESUME · YES <id>/NO <id> (transactional) · attachments (10 MiB SSRF-checked) · guarded cost log
                 ▼
 coordinator (LlmAgent, gemini-3.5-flash)  ── before_agent_callback: context bundle
   │   profile · household · memories · standing rules · open tasks · local time · weather
   ├── travel        ├── health        ├── money         ├── vendors      ├── food
   ├── cancellations ├── inbox         ├── paperwork     ├── watches      ├── makers
   └── webnav (gemini-3.8-flash computer-use, serialized + READ_ONLY_COMPUTER_ACTIONS checkout allowlist)
                 ▼ tools
   FREE:   weather (Open-Meteo) · geocode · places/nearby/travel_time (Google) · gmail read · calendar read
           duffel/hotel/ground search · get_hotel_rates · GoogleSearchTool · browser read · handoff_script · memory/profile · holds & watches
   GATED:  send_email · send_whatsapp · place_call · create_calendar_event · fill_form · pay_on_site · cancel_in_portal
           book_flight · book_ground_travel · book_hotel · set_standing_rule (policy-only confirmation)
                 ▼
   Firestore: users · memories · standing_rules · approvals · receipts · spend_daily · tasks · costs · messages · deletions · config
   Cloud Scheduler → /scheduler/tick (OIDC or X-Api-Key)   ·   lifeadmin-browser-worker (IAM + X-Worker-Secret + GCSFuse /mnt/profiles)
```

## Use-case coverage

| Family | Specialist | What it can do now | Needs |
|---|---|---|---|
| Health & appointments | health | in-network search (Places), shortlist, call (`place_call`) or prefill intake (`fill_form`) after approval, file superbills from a photo | voice bridge (`VOICE_AGENT_URL`) |
| Bills & money | money | read a notice photo, find related unpaid items, zombie subscriptions; `pay_on_site` / `mint_virtual_card` disabled (`unsupported`) as safety stopgap | per-site worker `pay` flow + manual/card settlement |
| Vendors & negotiation | vendors | message vendors on WhatsApp (`send_whatsapp`), route vendor replies fail-closed with `sender_verified=False`, compare quotes in plain text | Twilio WhatsApp; durable `vendor_threads` |
| Bookings & travel | travel | Duffel Air v2 flight search/order (`book_flight` validates offer ID + test/live parity, auto-refunds deterministic failures), calendar events; `book_hotel`/`book_ground_travel` fail closed (`unsupported`) | manual Stripe capture, required passenger PII, Stays coords |
| Food & groceries | food | reads pages / prefills labeled forms via remote browser worker timed to calendar and travel time | per-site submit flows |
| Cancellations | cancellations | find deadlines in email, `cancel_in_portal` (worker returns `needs_human`), watch for refund | per-site worker `cancel` flow |
| Email, messages, calendar | inbox | digest, conflicts, CRLF-hardened replies; query + post-read OTP/2FA/reset blocking; nonce-wrapped email/calendar fields via `guard.wrap` | SPF/DKIM + default `sender_verified=False` for inbound email |
| Government & paperwork | paperwork | read a form/letter photo, prefill labeled fields (`fill_form` does not auto-submit) | — |
| Standing watches | watches | polls holds/watches every 5 minutes via `/scheduler/tick` (`due_tasks()` excludes open `call` tasks and null `next_run`) | transactional `due_tasks` leasing |
| Making things | makers | drafts dispute letters, scripts, packets (also currently wired with `INBOX_READ` and `SEND_AS_USER`) | remove `SEND_AS_USER` in Phase 4 |
| Long-tail sites with no API (Amtrak, DMV, insurer portals) | webnav | drives a real browser via Gemini 3.8 computer-use (`READ_ONLY_COMPUTER_ACTIONS` allowlist + fail-closed policy backstop) | move to remote browser worker + remove Chromium/state handle from core |

Context APIs for personalisation: **Open-Meteo** weather and geocoding (free), **Google Places (New)** for nearby providers, **Google Routes** for travel time, and local time from profile timezone. `context.build()` fetches up to 30 memories from Firestore and `context.render()` injects the first 15 into instructions.

## Security & harness controls (implemented post-PR #10)

- **Approval gating (`app/harness/approvals.py`, `app/core.py`):**
  - `set_standing_rule` requires explicit user confirmation (`policy_only_confirmation`, never auto-approved); `_matches_standing_rule` requires exact `action_label` match, plus a strictly positive `max_amount` for `MONEY_KINDS` (`pay`, `book`, `buy`, `subscribe`; send/call rules may omit `max_amount`).
  - `describe_for_user` renders all sensitive fields (`summary`, `total`/`amount`, `currency`, `recipient`, `subject`, `url`, `fields`, `text`, `goal`), appends `Approval ID: <aid>`, and redacts PAN-like digit sequences.
  - Approval resumes require explicit `YES <id>` or `NO <id>`, verified transactionally via `state.resolve_approval_atomic` (`pending -> resolving/declining -> approved/declined/pending/approved_uncertain`); `state.pending_approval` normalizes naive timestamps to UTC and expires via `resolve_approval_atomic`.
- **Daily spend protection (`app/harness/state.py`, `app/harness/approvals.py`):**
  - `MONEY_KINDS` transactions reserve funds atomically in `spend_daily/{user_id}_{yyyy-mm-dd}` using exact `Decimal` math (`reserve_spend` / `commit_spend` / `release_spend`), converting non-USD currencies fail-closed via `FX_RATES_TO_USD` (including when seeding `spent_today()` from `receipts`).
  - `_finalize_spend` releases on deterministic errors/simulations and commits on confirmed orders or `pending_reconciliation` (with `_safe_write_receipt` guarding post-charge receipt writes).
- **Prompt injection & sender isolation (`app/harness/guard.py`, `app/core.py`, `app/main.py`):**
  - `guard.wrap` delimits external data with per-call random hex nonces (`[content from ...; nonce=...]` ... `[/content nonce=...]`) and sanitizes source labels against control/delimiter injection.
  - Unverified senders (`sender_verified=False`, including vendor WhatsApp replies and `/voice/status`) cannot trigger consent prompts, `DELETE`/`STOP`/`RESUME`/`AGREE`/`YES`/`NO` commands, or paused/unconsented turns, and always reply to `_preferred_channel(user)`.
  - `/voice/status` sets `wrap_text=False` with `sender_verified=False` so `CALL ENDED` wraps untrusted transcript text once without breaking `coordinator` routing, and `place_call` passes `?task_id=<tid>` so transactional `claim_call_task` and `activate_call_task` close fast-failing calls cleanly without reopening completed tasks.
  - Attachment downloads enforce HTTPS + `ALLOWED_MEDIA_HOSTS`, redirect validation via `app/harness/url_guard.py`, and a 10 MiB streaming cap.
- **Ingress & worker auth (`app/auth.py`, `worker/security.py`, `worker/browser_worker.py`):**
  - `/api/message` requires `Authorization: Bearer <Google OIDC JWT>` verified against `OIDC_AUDIENCES` and maps identity strictly via Firestore `oidc_sub` (`find_user_by_oidc_sub`).
  - `/webhook/whatsapp` and `/voice/status` verify `X-Twilio-Signature` against canonical `PUBLIC_BASE_URL`; `/webhook/imessage` verifies `X-Signature` HMAC-SHA256; `/webhook/email` verifies HTTP Basic Auth (`EMAIL_WEBHOOK_TOKEN`); `/scheduler/tick` verifies `X-Api-Key` or Cloud Scheduler OIDC (`SCHEDULER_SA_EMAIL`). All fail closed when unconfigured.
  - `lifeadmin-browser-worker` requires `X-Worker-Secret` + Cloud Run IAM (`--no-allow-unauthenticated`), validates profile paths strictly within `PROFILE_DIR`, blocks private/loopback/metadata IP literals and redirect targets via `worker/security.py`, and runs with `WORKER_CONCURRENCY=1` + GCSFuse `/mnt/profiles` volume mount in `deploy_production.sh`.
- **Google Workspace & Payments safety (`app/tools/google_workspace.py`, `app/tools/payments.py`, `app/tools/travel.py`):**
  - `send_email` rejects CRLF/control characters and multi-recipient headers; `search_email` and `read_email` strip/block OTP, 2FA, magic-link, and password-reset messages across query, subject, snippet, and decoded HTML/multipart bodies.
  - `book_hotel` and `book_ground_travel` fail closed (`status="unsupported"`); `payments.mint_virtual_card` and `browser.pay_on_site` are disabled; `payments._to_minor_units` uses exact `Decimal` ISO-4217 currency scaling; live `book_flight` rejects malformed `offer_id` and mismatched Stripe/Duffel test-vs-live credentials before charging.

## Run & Deploy

```bash
pip install -r requirements.txt && cp .env.example .env
pytest -q                                   # 261 tests across 14 test_*.py modules
python -m app.admin enroll u_sam "Sam" whatsapp=+16175550100 email=sam@example.com
python -m app.admin link-oidc u_sam "<google-oidc-sub>"
uvicorn app.main:app --port 8080

# Call /api/message with a valid Google OIDC Bearer token whose `sub` is linked via `admin link-oidc`:
curl -X POST http://localhost:8080/api/message \
     -H "Authorization: Bearer $OIDC_ID_TOKEN" \
     -H 'Content-Type: application/json' \
     -d '{"text":"agree"}'
```

- **Production deploy (`bash deploy_production.sh`):** Deploys `lifeadmin-browser-worker` (`--no-allow-unauthenticated`, Gen2 execution environment, GCSFuse bucket mount to `/mnt/profiles`, `WORKER_CONCURRENCY=1`) and `lifeadmin-core` (`--update-env-vars`, Secret Manager bindings, configurable `CORE_ALLOW_UNAUTHENTICATED=true|false` + matching Cloud Scheduler OIDC/`X-Api-Key` configuration).
- **Local / single-service dev (`bash deploy.sh`):** Minimal single-service Cloud Run helper (`--no-cpu-throttling`, Secret Manager scheduler key); see `deploy_production.sh` for two-service worker auth and profile mount.
- **Browser worker locally:** `uvicorn worker.browser_worker:app --port 9090` (with `playwright install chromium` and `WORKER_SHARED_SECRET`), then set `BROWSER_WORKER_URL=http://127.0.0.1:9090` and `ALLOW_INSECURE_WORKER_HTTP=true` for loopback HTTP development only.

## Layout

```
app/
  main.py                  FastAPI webhooks (/webhook/*, /voice/status), /api/message (OIDC), /scheduler/tick
  auth.py                  Fail-closed Google OIDC, Twilio HMAC, Basic Auth, and Scheduler token verification
  admin.py                 Operator CLI (enroll, link-oidc, cap, pause/resume, kill, stats)
  core.py                  Envelope -> agent turn -> Outbound; YES <id>/NO <id> resume; attachment SSRF/size caps; guarded cost logging
  envelope.py              Inbound / Outbound Pydantic schemas
  channels/adapters.py     WhatsApp, iMessage, Email, Web adapters + fail-closed vendor reply attribution
  agents/root.py           coordinator + context bundle
  agents/specialists.py    10 domain specialists
  agents/shared.py         toolsets, house rules, Gemini 3.5/3.8 defaults
  agents/webnav.py         Gemini computer-use agent + serialized backstop + decline stub
  harness/approvals.py     Three-tier gate, transactional spend reservations, PAN redaction, TurnTracker
  harness/guard.py         Per-call nonce wrapping, injection detection, sender scoring
  harness/context.py       Per-turn context bundle (weather, time, rules, tasks, memories)
  harness/state.py         Firestore state, transactional approvals/spend_daily/call tasks, FX conversion
  harness/url_guard.py     Public HTTP/HTTPS URL + redirect SSRF guard for media & worker calls
  tools/                   weather, places, google_workspace, messaging, browser, payments, travel, duffel, computer, memory_tools, tasks
worker/
  browser_worker.py        Cloud Run Playwright worker (X-Worker-Secret auth, SSRF route handler, path-contained profiles)
  security.py              Worker secret verification, safe profile path resolution, public URL/IP validation
  Dockerfile
scripts/
  chat.py, e2e_verify.py   Interactive CLI and E2E verification harness (OIDC + X-Worker-Secret + X-Serverless-Authorization)
tests/                     14 test_*.py modules + conftest.py (261 tests)
```
