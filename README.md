# lifeadmin — multi-agent backend on Google ADK 2

A backend for an assistant that finishes errands: doctors, bills, vendors, travel, food, cancellations, inbox,
paperwork, standing watches, making things. One core, many channels. The channel adapters (WhatsApp, iMessage,
email, web/mobile) are thin; everything that matters lives behind a channel-agnostic `Inbound → Outbound` envelope.

Built on **ADK 2.x** (`google-adk>=2.0`): the coordinator is an `LlmAgent` with ten specialist `sub_agents`
(ADK's native transfer), and the approval layer uses ADK 2's built-in **tool confirmation**
(`FunctionTool(..., require_confirmation=callable)`) so a gated tool pauses the run and can only be resumed by
a `FunctionResponse` the gateway builds after a human reply. That is verified end to end in
`tests/test_adk_confirmation_flow.py` with a scripted model.

```
 WhatsApp / iMessage / email / web / mobile / scheduler
                 │  channels/adapters.py  →  Inbound
                 ▼
 core.py   consent · DELETE · YES/NO resume · attachments → Gemini parts · cost log
                 ▼
 coordinator (LlmAgent)  ── before_agent_callback: context bundle
   │   profile · household · memories · standing rules · open tasks · local time · weather
   ├── travel        ├── health        ├── money         ├── vendors      ├── food
   ├── cancellations ├── inbox         ├── paperwork     ├── watches      └── makers
                 ▼ tools
   FREE:   weather (Open-Meteo) · geocode · places/nearby/travel_time (Google) · gmail read · calendar read
           duffel search · browser read · memory/profile · holds & watches
   GATED:  send_email · send_whatsapp · place_call · fill_form · pay_on_site · cancel_in_portal
           book_flight · book_hotel · create_calendar_event (with invitees)
                 ▼
   Firestore: users · memories · standing_rules · approvals · receipts · tasks · costs · messages · deletions
   Cloud Scheduler → /scheduler/tick every 5 min (holds, watches)   ·   browser worker (Playwright, per-user profile)
```

## Use-case coverage (from the Instinct evidence)

| Family | Specialist | What it can do now | Needs |
|---|---|---|---|
| Health & appointments | health | in-network search (Places), shortlist, call or fill intake after approval, file superbills from a photo | browser worker, voice bridge |
| Bills & money | money | read a notice photo, find related unpaid items, pay on the public site with a one-time virtual card, find zombie subscriptions from email, negotiate then hand off a script | browser worker, Stripe Issuing |
| Vendors & negotiation | vendors | message vendors on WhatsApp as the user (approved once per text), collect replies via a watch, compare in plain text | Twilio WhatsApp |
| Bookings & travel | travel | multi-airport flight search, find unused credit in email, hotels, check-in watch, calendar | Duffel, Stripe |
| Food & groceries | food | cart via browser, timed to calendar and travel time | browser worker |
| Cancellations | cancellations | find deadlines in email, cancel in portal, watch for refund | browser worker |
| Email, messages, calendar | inbox | digest, unsubscribes, conflicts, follow-ups in the user's voice; unknown senders can't trigger actions | Google OAuth |
| Government & paperwork | paperwork | read a form/letter photo, prefill from profile and email, submit after approval | browser worker |
| Standing watches | watches | tickets, cancellations, restocks, slots on a schedule; acts only under a standing rule | scheduler |
| Making things | makers | documents, scripts, write-ups | — |
| Long-tail sites with no API (Amtrak, DMV, insurer portals) | webnav | drives a real browser via Gemini computer-use, screenshot in / click-or-type out | browser worker with Playwright |

Context APIs added for personalisation: **Open-Meteo** weather and geocoding (free), **Google Places (New)**
for nearby providers, **Google Routes** for travel time, local time from the profile timezone. The bundle is
loaded once per turn and rendered into the coordinator instruction, so every specialist sees "it will rain
Saturday", "she's in Lisbon time", "the wife is Ana", "holding an Uber".

## Product rules, in code

- Free / standing / every-time approval levels (`harness/approvals.py`). Standing rules are matched by
  `action_label` and amount cap; credential actions are never covered by a rule.
- The approval message shows the exact recipient, text or total (`describe_for_user`). Expires in 30 minutes.
- Email bodies, web pages and vendor replies are wrapped as data (`harness/guard.py`); injection-looking text is
  flagged; unknown senders are labelled.
- Verification-code and password-reset mail is excluded at the Gmail query (`google_workspace.EXCLUDE`).
- The browser worker returns `needs_human` on CAPTCHA / OTP / reset; it never works around them.
- Payments on third-party sites use a single-use virtual card capped at the approved amount; the real card is never seen.
- Receipts for every world-changing action; DELETE and `forget_source` remove data and log the deletion.
- Kill switch and per-user daily cap enforced inside the gate, before any tool runs.

## Computer use, for sites with no API

`webnav` (`agents/webnav.py`) is a specialist built on ADK 2's `BaseComputer` / `ComputerUseToolset`, paired
with Gemini's computer-use model (`gemini-2.5-computer-use-preview-10-2025`). It looks at a screenshot,
decides where to click or type, and a Playwright backend (`tools/computer.py`, `PlaywrightComputer`)
executes it — for sites like Amtrak that have no API and no predictable field labels, unlike the
`fill_form`/`pay_on_site` tools used elsewhere, which assume known labels.

Two independent safety layers, not one:
1. **The model's own judgment.** Gemini's computer-use model attaches a `safety_decision` to actions it
   judges risky (e.g. a final "Purchase" button); ADK routes that through the same `request_confirmation`
   pause used everywhere else in this codebase, so it resumes exactly like any other gated tool.
2. **A code-level backstop that does not trust the model alone** (`checkout_backstop`). After every
   action, the page URL and title are checked against `CHECKOUT_MARKERS` (checkout, payment, billing,
   purchase, place-order…); if it matches and the model did not already ask, the backstop forces a pause
   itself. Reading and scrolling are never gated — only actions that change the page on a checkout-like
   screen.

The coordinator prefers API-backed specialists (`travel` via Duffel, `health`/`money` via Places and the
browser's form tools) and only routes to `webnav` when those do not cover the site. Computer use is
slower and costs more per step, since every action round-trips a screenshot through the model.

Tested in `tests/test_computer_use.py` with a fake `BaseComputer` (no browser, no Gemini call): the
backstop lets read-only and non-checkout actions through, pauses a click on a checkout-like URL even when
the model raised no flag of its own, and lets the identical call through once approved.

## Run

```bash
pip install -r requirements.txt && cp .env.example .env
pytest -q                                   # 25 tests, no network, includes the ADK 2 pause/resume flow
python -m app.admin enroll u_sam "Sam" whatsapp=+16175550100 email=sam@example.com
uvicorn app.main:app --port 8080
curl -X POST localhost:8080/api/message -H 'X-User-Id: u_sam' -H 'X-Api-Key: change-me' \
     -H 'Content-Type: application/json' -d '{"text":"agree"}'
curl -X POST localhost:8080/api/message -H 'X-User-Id: u_sam' -H 'X-Api-Key: change-me' \
     -H 'Content-Type: application/json' -d '{"text":"find me an in-network dentist near Framingham next week"}'
```
Send a photo: `{"text":"pls handle","attachments":[{"mime_type":"image/jpeg","data_b64":"..."}]}`.

Deploy: `./deploy.sh` (Cloud Run + Cloud Scheduler tick). Browser worker: `uvicorn worker.browser_worker:app`
on its own Cloud Run service with `playwright install chromium`, set `BROWSER_WORKER_URL`.

## What is stubbed and why

- **Browser flows per site** (`worker/browser_worker.py`): reading works; pay/cancel/submit need a per-domain
  flow because every portal differs. Add `flows/<domain>.py` as you meet them.
- **Voice** (`place_call`): needs a Twilio ↔ Gemini Live bridge at `VOICE_AGENT_URL`; without it the agent hands
  the user a number and a script.
- **Groceries / delivery**: no public APIs; goes through the browser worker.
- **iMessage**: managed vendor; keep WhatsApp/SMS as fallback.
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
  tools/             weather, places, google_workspace, messaging, browser, payments, travel, memory_tools, tasks
worker/browser_worker.py
tests/               approvals, guard/context, core, adapters, ADK confirmation flow
```
