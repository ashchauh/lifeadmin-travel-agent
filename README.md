# lifeadmin — multi-agent backend on Google ADK 2

> [!CAUTION]
> **Early prototype — not production-ready.** Do not deploy this repository to a live Cloud Run environment, shared GCP project, or with real user data or live Stripe, Duffel, Twilio, or Google credentials at this baseline. Key gaps:
>
> - **Stubbed / incomplete booking paths:** `book_hotel`, `book_ground_travel`, and `search_ground_travel` are stubs (the booking helpers currently call `charge_saved_card` before returning fabricated references), `search_flights` falls back to simulated results on error or empty results, `search_hotels` and `get_hotel_rates` fall back when `DUFFEL_TOKEN` is unset or an exception is raised (returning empty lists on empty responses), `book_flight` charges before confirming Duffel status without refunding on failure, and `browser_worker.py` `pay`/`cancel` return `needs_human`.
> - **`webnav` Cloud Run limitations:** `webnav` launches Playwright Chromium **in-process** inside `lifeadmin-core`, whose `Dockerfile` does not install Chromium. Default Gemini 2.5 model IDs in code are retired on Vertex AI.
> - **Unfinished security perimeter:** Both deploy scripts pass `--allow-unauthenticated`, `lifeadmin-browser-worker` has no request auth, WhatsApp/email/voice webhooks are unsigned (iMessage HMAC fails open when blank), `core.py` skips `sender_verified` on `YES`/`NO`/`DELETE`/`STOP`/`RESUME`/`AGREE` and replies to `inb.channel_address` (allowing WhatsApp vendor replies to trigger `YES`/`DELETE`), `set_standing_rule` is ungated and coerces `max_amount=0` to unlimited, and the GCS profile bucket created by `deploy_production.sh` is not mounted.
>
> *If an instance is already deployed with live credentials:* remove the `allUsers` `roles/run.invoker` IAM binding from `lifeadmin-browser-worker`, rotate `INTERNAL_API_KEY` and any exposed webhook/API secrets, and audit Firestore `receipts` for unrefunded charges, live Duffel orders paired with `pi_sim_` payments, and open Stripe Issuing cards.

A backend prototype for an assistant that finishes errands: doctors, bills, vendors, travel, food, cancellations, inbox,
paperwork, standing watches, making things. One core, many channels. The channel adapters (WhatsApp, iMessage,
email, web/mobile) are thin; everything that matters lives behind a channel-agnostic `Inbound → Outbound` envelope.

Built on **ADK 2.x** (`google-adk>=2.0`): the coordinator is an `LlmAgent` with **11 `sub_agents`**
(10 domain specialists plus `webnav`, using ADK's native transfer), and the approval layer uses ADK 2's built-in
**tool confirmation** (`FunctionTool(..., require_confirmation=callable)`) so a gated tool pauses the run and
resumes when the gateway injects a `FunctionResponse` (no signature attached) after a human reply. That flow is
exercised in `tests/test_adk_confirmation_flow.py` with a scripted model. *(Hardening `approval_id` matching,
`set_standing_rule` gating, and webhook/API auth is planned in follow-up changes.)*

```
 WhatsApp / iMessage / email / web / mobile / scheduler
                 │  channels/adapters.py  →  Inbound
                 ▼
 core.py   consent · DELETE · YES/NO resume · attachments → Gemini parts · cost log
                 ▼
 coordinator (LlmAgent)  ── before_agent_callback: context bundle
   │   profile · household · memories · standing rules · open tasks · local time · weather
   ├── travel        ├── health        ├── money         ├── vendors      ├── food
   ├── cancellations ├── inbox         ├── paperwork     ├── watches      ├── makers
   └── webnav (in-process Playwright)
                 ▼ tools
   FREE:   weather (Open-Meteo) · geocode · places/nearby/travel_time (Google) · gmail read · calendar read
           duffel/hotel/ground search · get_hotel_rates · GoogleSearchTool · browser read · handoff_script · memory/profile · holds & watches
   GATED:  send_email · send_whatsapp · place_call · fill_form · pay_on_site · cancel_in_portal
           book_flight · book_ground_travel · book_hotel · create_calendar_event (unconditionally gated)
                 ▼
   Firestore: users · memories · standing_rules · approvals · receipts · tasks · costs · messages · deletions · config
   Cloud Scheduler → /scheduler/tick every 5 min (holds, watches)   ·   browser worker (Playwright, ephemeral profile in Cloud Run)
```

## Use-case coverage (from the Instinct evidence)

| Family | Specialist | What it can do now | Needs |
|---|---|---|---|
| Health & appointments | health | in-network search (Places), shortlist, call or fill intake after approval, file superbills from a photo | browser worker, voice bridge |
| Bills & money | money | read a notice photo, find related unpaid items, pay via `pay_on_site` (worker `pay` is currently stubbed), find zombie subscriptions from email, negotiate then hand off a script | browser worker (per-site pay flow), Stripe Issuing |
| Vendors & negotiation | vendors | message vendors on WhatsApp as the user (approved once per text), collect replies via a watch, compare in plain text | Twilio WhatsApp |
| Bookings & travel | travel | multi-airport flight search, find unused credit in email, stubbed ground/hotel search and booking, check-in watch, calendar | Duffel, Stripe |
| Food & groceries | food | read pages / fill forms via browser, timed to calendar and travel time | browser worker (per-site submit flow) |
| Cancellations | cancellations | find deadlines in email, `cancel_in_portal` (worker `cancel` is currently stubbed), watch for refund | browser worker (per-site cancel flow) |
| Email, messages, calendar | inbox | digest, unsubscribes, conflicts, follow-ups in the user's voice; senders are labeled via `guard.score_sender` (advisory only; `known_contacts` is not yet populated, and `core.py` skips `sender_verified` on `YES`/`DELETE` commands) | Google OAuth |
| Government & paperwork | paperwork | read a form/letter photo, prefill labeled fields (`fill_form` does not auto-submit) | browser worker |
| Standing watches | watches | tickets, cancellations, restocks, slots on a schedule; acts under a standing rule when matched | scheduler |
| Making things | makers | documents, scripts, write-ups (also currently wired with `INBOX_READ` and `SEND_AS_USER`, which includes four gated tools plus free `handoff_script`) | — |
| Long-tail sites with no API (Amtrak, DMV, insurer portals) | webnav | drives a real browser via Gemini computer-use, screenshot in / click-or-type out | in-process Playwright + Chromium (not installed in core `Dockerfile`) |

Context APIs added for personalisation: **Open-Meteo** weather and geocoding (free), **Google Places (New)**
for nearby providers, **Google Routes** for travel time, local time from the profile timezone. `context.build()`
fetches up to 30 memories from Firestore and `context.render()` injects the first 15 into the instruction.
*(At this baseline, `context.build()` is wired into `core.py`, `root.py`, and `shared.py`, so a transferred turn
can invoke it up to three times; `core.py` also calls `sess.state.update()` on a copied session object.)*

## Product rules, in code (current baseline vs. target)

- Free / standing / every-time approval levels (`harness/approvals.py`). Standing rules are intended to match by
  `action_label` and amount cap; `login`/`credential` kinds are never covered by a rule (no tool currently
  registers those kinds). *(Baseline caveat: gated tool signatures do not yet declare `action_label`, so
  `_matches_standing_rule` falls back to `kind` (`pay`, `book`, `send_as_user`, `call_as_user`);
  `set_standing_rule` is ungated on all 12 agents and coerces `max_amount=0` to `None`/unlimited; and `condition`
  text is not code-enforced.)*
- The approval message (`describe_for_user`) shows `summary`, `total`/`amount`, `recipient`, and `text` (other
  fields such as `subject`, `url`, `fields`, and `approval_id` are not yet rendered). Approval docs expire in
  30 minutes.
- Email bodies, web pages and vendor replies are wrapped as data (`harness/guard.py`, prefix-only at baseline);
  injection-looking text is flagged; unknown senders are labeled (advisory only). At this baseline `core.py`
  does not check `sender_verified` before executing `YES`/`NO`/`DELETE`/`STOP`/`RESUME`/`AGREE`, and `_reply`
  sends responses back to `inb.channel_address`.
- Verification-code and password-reset mail is excluded at the `search_email` Gmail query (`google_workspace.EXCLUDE`,
  unparenthesized `-subject:` filter); `read_email` filters neither subject nor body.
- The browser worker returns `needs_human` on CAPTCHA / OTP / reset prompts it detects; it never works around them.
- Target design for third-party site payments is a single-use virtual card capped at the approved amount.
  *(Baseline caveat: `mint_virtual_card` currently uses `interval: "per_authorization"` rather than single-use,
  omits `status="active"`, discards `card.id`, multiplies floats by `100`, and `pay_on_site` sends card details
  to the stubbed worker `pay` action.)*
- Receipts are written by several gated tools (including simulated/stubbed travel tools); `place_call`,
  `webnav`, and non-`done` `fill_form` calls do not write receipts. `DELETE` (after consent; currently also
  reachable without `sender_verified`) removes user documents from Firestore (including `users/{user_id}` and its
  stored `google_oauth` field) and writes a plain dict entry in `deletions` (no cryptographic signature); it does
  not yet delete ADK sessions or browser profiles, revoke OAuth grants at Google, or remove the `user_id` entry
  in `deletions`.
- Kill switch and per-user daily cap are checked inside `approvals.gated()` for gated tools only; they are
  skipped by free tools and `webnav`, while `run_scheduled` skips checking `kill_switch` (as well as `paused` and
  `consented`) before launching a scheduled turn (gated tools invoked during that turn still run through
  `approvals.gated()`). `spent_today()` is non-transactional and currently returns `0.0` on Firestore errors.

## Computer use, for sites with no API

`webnav` (`agents/webnav.py`) is a specialist built on ADK 2's `BaseComputer` / `ComputerUseToolset`, paired
at this baseline with `gemini-2.5-computer-use-preview-10-2025` *(shut down on Vertex AI; upgrade to a supported
Gemini 3.x model together with updating `checkout_backstop`)*. It looks at a screenshot, decides where to click
or type, and an **in-process** Playwright backend (`tools/computer.py`, `PlaywrightComputer`) executes it — for
sites like Amtrak that have no API and no predictable field labels, unlike the `fill_form`/`pay_on_site` tools
used elsewhere, which assume known labels.

> [!NOTE]
> **Cloud Run limitations for `webnav`:** `webnav` currently runs Playwright inside `lifeadmin-core` (not inside
> `lifeadmin-browser-worker`), the core `Dockerfile` does not run `playwright install chromium`, the
> `PlaywrightComputer` handle is stored directly in session state under `"_computer"` (not JSON-serializable for
> `VertexAiSessionService`), `initialize()` is non-idempotent, and `release_computer` closes the browser when an
> approval pauses. Do not rely on `webnav` in Cloud Run until it is moved behind a remote worker and updated.

Two safety layers are sketched in code:
1. **The model's own judgment.** Gemini's computer-use model attaches a `safety_decision` to actions it
   judges risky (e.g. a final "Purchase" button); ADK routes that through the same `request_confirmation`
   pause used everywhere else in this codebase.
2. **A code-level backstop** (`checkout_backstop`). After every action, the page URL and title are checked
   against `CHECKOUT_MARKERS` (checkout, payment, billing, purchase, place-order…); if it matches and the model
   did not already ask, the backstop forces a pause. *(Baseline caveat: `checkout_backstop` currently checks only
   four legacy tool names — `click_at`, `type_text_at`, `key_combination`, `drag_and_drop` — fails open when
   `_computer` is `None`, and skips `kill_switch`/`paused` checks. Upgrading to Gemini 3.x tool names requires
   inverting this to a read-only allowlist first.)*

The coordinator prefers API-backed specialists (`travel` via Duffel, `health`/`money` via Places and the
browser's form tools) and only routes to `webnav` when those do not cover the site. Computer use is
slower and costs more per step, since every action round-trips a screenshot through the model.

Tested in `tests/test_computer_use.py` with a fake `BaseComputer` (no browser, no Gemini call): at this baseline
the tests set `checkout_flagged` manually and check that `checkout_backstop` allows non-listed/non-checkout
actions through, pauses `click_at` when flagged, and lets the call through once `confirmed=True` (they do not
yet exercise `PlaywrightComputer._state()` directly).

## Run

```bash
pip install -r requirements.txt && cp .env.example .env
pytest -q                                   # 43 tests across 9 files (clear live env vars first; see caution above)
python -m app.admin enroll u_sam "Sam" whatsapp=+16175550100 email=sam@example.com
uvicorn app.main:app --port 8080
curl -X POST localhost:8080/api/message -H 'X-User-Id: u_sam' -H 'X-Api-Key: change-me' \
     -H 'Content-Type: application/json' -d '{"text":"agree"}'
curl -X POST localhost:8080/api/message -H 'X-User-Id: u_sam' -H 'X-Api-Key: change-me' \
     -H 'Content-Type: application/json' -d '{"text":"find me an in-network dentist near Framingham next week"}'
```
Send a photo: `{"text":"pls handle","attachments":[{"mime_type":"image/jpeg","data_b64":"..."}]}`.

Deploy (prototype only — see caution banner above): `bash deploy.sh` (note `deploy.sh` is currently mode `0644`,
deploys service `lifeadmin` with `--allow-unauthenticated` and without `--no-cpu-throttling`, plus a Cloud
Scheduler tick). `deploy_production.sh` deploys `lifeadmin-browser-worker` and `lifeadmin-core`, currently also
with `--allow-unauthenticated` and without mounting the created GCS profile bucket. Browser worker locally:
`uvicorn worker.browser_worker:app` with `playwright install chromium`, then set `BROWSER_WORKER_URL`.

## What is stubbed and why

- **Flights fallback** (`app/tools/travel.py`): `search_flights` uses Duffel Air v2 when `DUFFEL_TOKEN` is set,
  but silently falls back to a simulated offer generator on error or empty results. `book_flight` currently calls
  `charge_saved_card` before checking Duffel/simulation status and does not call `refund()` on failure (returning
  a fake PNR instead).
- **Hotels** (`app/tools/travel.py`): `book_hotel` is a stub that calls `charge_saved_card` and returns a
  fabricated `HTL-` reference with no provider call. `search_hotels` sends `location.query` instead of Duffel
  Stays v2 `geographic_coordinates` and falls back to simulated hotels when `DUFFEL_TOKEN` is unset or an
  exception is raised (returning `[]` on an empty response).
- **Ground travel** (`app/tools/travel.py`): `search_ground_travel` is a stub returning hardcoded Boston-to-NYC
  options regardless of input. `book_ground_travel` is a stub that calls `charge_saved_card` and returns a
  fabricated `GT-` reference with no provider call.
- **Browser flows per site** (`worker/browser_worker.py`): `read` works; `fill_form` fills labeled fields and
  returns `filled_not_submitted`; `pay` and `cancel` are stubs returning `needs_human` (no `flows/` directory
  exists yet). `pay_on_site` currently calls `mint_virtual_card` before hitting the stubbed `pay` action.
- **Voice** (`place_call`): needs a Twilio ↔ Gemini Live bridge at `VOICE_AGENT_URL`; without it the agent hands
  the user a number and a script.
- **Groceries / delivery**: no public APIs; goes through the browser worker.
- **iMessage**: managed vendor; keep WhatsApp/SMS as fallback (`"sms"` currently shares the WhatsApp adapter).
- **Google OAuth connect flow**: the tools read `users.google_oauth`; add the consent redirect in your web app.

## Layout

```
app/
  main.py            webhooks per channel, /api/message, /scheduler/tick, /voice/status
  core.py            envelope → agent turn → outbound; YES/NO resume; attachments
  envelope.py        Inbound / Outbound
  channels/adapters.py  WhatsApp, iMessage, Email, Web
  agents/root.py     coordinator + context injection
  agents/specialists.py  ten specialists and their playbooks
  agents/shared.py   toolsets, house rules
  harness/approvals.py  three-level gate on ADK tool confirmation
  harness/guard.py   data-not-instructions, sender scoring
  harness/context.py per-turn bundle (weather, time, rules, tasks, memories)
  harness/state.py   Firestore
  tools/             weather, places, google_workspace, messaging, browser, payments, travel, duffel, computer, memory_tools, tasks
worker/browser_worker.py
tests/               9 test modules (approvals, guard/context, core, adapters, ADK confirmation flow, demo flow, computer use, dynamic flights/search, Duffel integration)
```
