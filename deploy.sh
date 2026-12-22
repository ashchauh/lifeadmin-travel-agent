#!/usr/bin/env bash
# Minimal dev deploy helper. For hardened production deployment (worker auth, secrets), use deploy_production.sh.
set -euo pipefail
PROJECT=${GOOGLE_CLOUD_PROJECT:?}; REGION=${GOOGLE_CLOUD_LOCATION:-us-central1}; SVC=lifeadmin
gcloud services enable run.googleapis.com firestore.googleapis.com aiplatform.googleapis.com secretmanager.googleapis.com cloudscheduler.googleapis.com --project "$PROJECT"
SECRETS="DUFFEL_TOKEN=duffel-token:latest,STRIPE_SECRET_KEY=stripe-secret:latest,TWILIO_AUTH_TOKEN=twilio-token:latest,GOOGLE_PLACES_API_KEY=places-key:latest,GOOGLE_OAUTH_CLIENT_SECRET=google-oauth-secret:latest,INTERNAL_API_KEY=internal-key:latest"
gcloud run deploy "$SVC" --source . --region "$REGION" --project "$PROJECT" --allow-unauthenticated \
  --min-instances 1 --max-instances 10 --concurrency 20 --timeout 300 \
  --set-env-vars "GOOGLE_CLOUD_PROJECT=$PROJECT,GOOGLE_CLOUD_LOCATION=$REGION,GOOGLE_GENAI_USE_VERTEXAI=TRUE,MODEL=${MODEL:-gemini-3.5-flash},SMART_MODEL=${SMART_MODEL:-gemini-3.8-flash},COMPUTER_USE_MODEL=${COMPUTER_USE_MODEL:-gemini-3.8-flash},AGENT_ENGINE_ID=${AGENT_ENGINE_ID:-},TWILIO_ACCOUNT_SID=${TWILIO_ACCOUNT_SID:-},TWILIO_WHATSAPP_FROM=${TWILIO_WHATSAPP_FROM:-},BROWSER_WORKER_URL=${BROWSER_WORKER_URL:-}" \
  --set-secrets "$SECRETS"
URL=$(gcloud run services describe "$SVC" --region "$REGION" --project "$PROJECT" --format='value(status.url)')
gcloud scheduler jobs create http "$SVC-tick" --location "$REGION" --project "$PROJECT" --schedule "*/5 * * * *" \
  --http-method POST --uri "$URL/scheduler/tick" --headers "X-Api-Key=${INTERNAL_API_KEY:-change-me}" 2>/dev/null || \
gcloud scheduler jobs update http "$SVC-tick" --location "$REGION" --project "$PROJECT" --uri "$URL/scheduler/tick"
echo "Deployed $URL   webhooks: /webhook/whatsapp /webhook/imessage /webhook/email   api: /api/message"
