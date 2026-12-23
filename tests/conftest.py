import os
import sys

import pytest

_CLEARED_ENV_VARS = (
    "DUFFEL_TOKEN",
    "STRIPE_SECRET_KEY",
    "STRIPE_ISSUING_CARDHOLDER",
    "AGENT_ENGINE_ID",
    "TWILIO_ACCOUNT_SID",
    "TWILIO_AUTH_TOKEN",
    "TWILIO_WHATSAPP_FROM",
    "TWILIO_VOICE_FROM",
    "SENDGRID_API_KEY",
    "IMESSAGE_API_KEY",
    "IMESSAGE_API_URL",
    "IMESSAGE_WEBHOOK_SECRET",
    "GOOGLE_PLACES_API_KEY",
    "GOOGLE_OAUTH_CLIENT_ID",
    "GOOGLE_OAUTH_CLIENT_SECRET",
    "INTERNAL_API_KEY",
    "EMAIL_WEBHOOK_TOKEN",
    "OIDC_AUDIENCES",
    "PUBLIC_BASE_URL",
    "SCHEDULER_SA_EMAIL",
    "ALLOWED_MEDIA_HOSTS",
    "ALLOW_LOCAL_WEBHOOK_URL",
    "BROWSER_WORKER_URL",
    "WORKER_SHARED_SECRET",
    "ALLOW_INSECURE_WORKER_HTTP",
    "ALLOW_SIMULATED_PAYMENTS",
    "ALLOW_SIMULATED_BOOKINGS",
    "FX_RATES_TO_USD",
    "PUSH_WEBHOOK_URL",
    "VOICE_AGENT_URL",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "MODEL",
    "SMART_MODEL",
    "COMPUTER_USE_MODEL",
    "GOOGLE_GENAI_USE_VERTEXAI",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "ASSISTANT_EMAIL",
    "DEFAULT_DAILY_CAP",
    "PRICE_PER_M_INPUT",
    "PRICE_PER_M_OUTPUT",
    "PROFILE_DIR",
    "HEADLESS",
)

for _var in _CLEARED_ENV_VARS:
    os.environ.pop(_var, None)

os.environ["GOOGLE_CLOUD_PROJECT"] = "test"
os.environ["GOOGLE_CLOUD_LOCATION"] = "us-central1"

_REPO_ROOT = os.path.dirname(os.path.dirname(__file__))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)


def _noop_load_dotenv(*_args, **_kwargs) -> bool:
    return False


def _unmocked_db():
    raise RuntimeError("unmocked Firestore in unit test")


try:
    import dotenv
except ImportError:
    dotenv = None  # type: ignore[assignment]
else:
    dotenv.load_dotenv = _noop_load_dotenv  # type: ignore[assignment]

try:
    import stripe
except ImportError:
    stripe = None  # type: ignore[assignment]
else:
    stripe.api_key = None

from app.harness import approvals, state

state._client = None
state.db = _unmocked_db


@pytest.fixture(autouse=True)
def _hermetic_test_env(monkeypatch):
    for var in _CLEARED_ENV_VARS:
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("GOOGLE_CLOUD_PROJECT", "test")
    monkeypatch.setenv("GOOGLE_CLOUD_LOCATION", "us-central1")
    if dotenv is not None:
        monkeypatch.setattr(dotenv, "load_dotenv", _noop_load_dotenv)
    if stripe is not None:
        monkeypatch.setattr(stripe, "api_key", None)
    monkeypatch.setattr(state, "_client", None)
    monkeypatch.setattr(state, "db", _unmocked_db)
    token = approvals._turn_tracker.set(None)
    try:
        yield
    finally:
        approvals._turn_tracker.reset(token)
