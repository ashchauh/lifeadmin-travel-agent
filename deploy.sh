#!/usr/bin/env bash
# Minimal single-service dev deploy helper. For hardened production deployment (worker auth, GCSFuse mount, fail-closed webhook secrets), use deploy_production.sh.
# Requires internal-key (and optional webhook/worker secrets) plus OIDC_AUDIENCES / PUBLIC_BASE_URL for /api/message and webhooks.
set -euo pipefail
PROJECT=${GOOGLE_CLOUD_PROJECT:?}; REGION=${GOOGLE_CLOUD_LOCATION:-us-central1}; SVC=lifeadmin
# Default to 1 instance while InMemorySessionService is active until remote webnav moves sessions to VertexAiSessionService.
CORE_MAX_INSTANCES="${CORE_MAX_INSTANCES:-1}"
if ! [[ "$CORE_MAX_INSTANCES" =~ ^[1-9][0-9]*$ ]]; then
  echo "Error: CORE_MAX_INSTANCES must be a positive integer." >&2
  exit 1
fi
gcloud services enable run.googleapis.com firestore.googleapis.com aiplatform.googleapis.com secretmanager.googleapis.com cloudscheduler.googleapis.com --project "$PROJECT"
SECRETS="DUFFEL_TOKEN=duffel-token:latest,STRIPE_SECRET_KEY=stripe-secret:latest,TWILIO_AUTH_TOKEN=twilio-token:latest,GOOGLE_PLACES_API_KEY=places-key:latest,GOOGLE_OAUTH_CLIENT_SECRET=google-oauth-secret:latest,INTERNAL_API_KEY=internal-key:latest"
DEV_ENV="^|^GOOGLE_CLOUD_PROJECT=$PROJECT|GOOGLE_CLOUD_LOCATION=$REGION|GOOGLE_GENAI_USE_VERTEXAI=TRUE|MODEL=${MODEL:-gemini-3.5-flash}|SMART_MODEL=${SMART_MODEL:-gemini-3.8-flash}|COMPUTER_USE_MODEL=${COMPUTER_USE_MODEL:-gemini-3.8-flash}|ASYNC_DISPATCH_MODE=${ASYNC_DISPATCH_MODE:-inline}"
for v in AGENT_ENGINE_ID TWILIO_ACCOUNT_SID TWILIO_WHATSAPP_FROM BROWSER_WORKER_URL PUBLIC_BASE_URL OIDC_AUDIENCES; do
  [ -n "${!v:-}" ] && DEV_ENV="${DEV_ENV}|${v}=${!v}"
done
gcloud run deploy "$SVC" --source . --region "$REGION" --project "$PROJECT" --allow-unauthenticated \
  --min-instances 1 --max-instances "$CORE_MAX_INSTANCES" --concurrency 20 --timeout 300 --no-cpu-throttling \
  --update-env-vars "$DEV_ENV" \
  --set-secrets "$SECRETS"
URL=$(gcloud run services describe "$SVC" --region "$REGION" --project "$PROJECT" --format='value(status.url)')
if [ -z "${PUBLIC_BASE_URL:-}" ]; then
  gcloud run services update "$SVC" --region "$REGION" --project "$PROJECT" --update-env-vars "^|^PUBLIC_BASE_URL=${URL}"
fi
SCHEDULER_KEY="${INTERNAL_API_KEY:-$(gcloud secrets versions access latest --secret=internal-key --project "$PROJECT")}"
gcloud scheduler jobs create http "$SVC-tick" --location "$REGION" --project "$PROJECT" --schedule "*/5 * * * *" \
  --http-method POST --uri "$URL/scheduler/tick" --headers "X-Api-Key=${SCHEDULER_KEY}" 2>/dev/null || \
gcloud scheduler jobs update http "$SVC-tick" --location "$REGION" --project "$PROJECT" --uri "$URL/scheduler/tick" --update-headers "X-Api-Key=${SCHEDULER_KEY}"
echo "Deployed $URL   webhooks: /webhook/whatsapp /webhook/imessage /webhook/email   api: /api/message"
