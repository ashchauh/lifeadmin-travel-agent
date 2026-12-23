#!/usr/bin/env bash
# ==============================================================================
# LifeAdmin: Production-Grade Hardened Google Cloud Deployment Script
# Target: Production Google Cloud Project | Region: us-central1 (default)
# ==============================================================================
set -euo pipefail
export PATH="$HOME/google-cloud-sdk/bin:$PATH"

PROJECT=${GOOGLE_CLOUD_PROJECT:?Error: Set GOOGLE_CLOUD_PROJECT environment variable}
REGION=${GOOGLE_CLOUD_LOCATION:-us-central1}
CORE_SVC="lifeadmin-core"
WORKER_SVC="lifeadmin-browser-worker"
PROFILES_BUCKET="${PROJECT}-lifeadmin-profiles"

echo "======================================================================"
echo "Deploying LifeAdmin to Project: $PROJECT (Region: $REGION)"
echo "======================================================================"

# 1. Enable Required GCP APIs
echo "--> Enabling GCP APIs..."
gcloud services enable \
  run.googleapis.com \
  firestore.googleapis.com \
  aiplatform.googleapis.com \
  secretmanager.googleapis.com \
  cloudscheduler.googleapis.com \
  cloudbuild.googleapis.com \
  artifactregistry.googleapis.com \
  --project "$PROJECT"

# 2. Provision GCS Bucket for Persistent Browser Profiles (if not exists)
echo "--> Verifying GCS persistent profile bucket..."
if ! gcloud storage buckets describe "gs://$PROFILES_BUCKET" --project "$PROJECT" >/dev/null 2>&1; then
  gcloud storage buckets create "gs://$PROFILES_BUCKET" --project "$PROJECT" --location "$REGION" || true
fi

# 3. Build and Deploy Browser Worker Service
echo "--> Deploying Browser Worker Microservice ($WORKER_SVC)..."
gcloud run deploy "$WORKER_SVC" \
  --source ./worker \
  --region "$REGION" \
  --project "$PROJECT" \
  --allow-unauthenticated \
  --cpu 2 \
  --memory 4Gi \
  --concurrency 10 \
  --timeout 300 \
  --set-env-vars "PROFILE_DIR=/mnt/profiles"

WORKER_URL=$(gcloud run services describe "$WORKER_SVC" --region "$REGION" --project "$PROJECT" --format='value(status.url)')
echo "Browser Worker deployed at: $WORKER_URL"

# 4. Define Secrets Mapping for Secret Manager
# Ensure required base secrets exist in Secret Manager
if ! gcloud secrets describe internal-key --project "$PROJECT" >/dev/null 2>&1; then
  echo "--> Creating secret 'internal-key' in Secret Manager..."
  openssl rand -hex 16 | tr -d '\n' | gcloud secrets create internal-key --data-file=- --project "$PROJECT"
fi

if ! gcloud secrets describe places-key --project "$PROJECT" >/dev/null 2>&1; then
  echo "--> Creating secret 'places-key' (placeholder) in Secret Manager..."
  echo -n "placeholder-places-key" | gcloud secrets create places-key --data-file=- --project "$PROJECT"
fi

SECRETS="INTERNAL_API_KEY=internal-key:latest,GOOGLE_PLACES_API_KEY=places-key:latest"

# Optional secrets appended if present in Secret Manager
for s in duffel-token:DUFFEL_TOKEN stripe-secret:STRIPE_SECRET_KEY twilio-token:TWILIO_AUTH_TOKEN google-oauth-secret:GOOGLE_OAUTH_CLIENT_SECRET; do
  SEC_NAME="${s%%:*}"
  ENV_NAME="${s##*:}"
  if gcloud secrets describe "$SEC_NAME" --project "$PROJECT" >/dev/null 2>&1; then
    SECRETS="$SECRETS,$ENV_NAME=$SEC_NAME:latest"
  fi
done

# 5. Build and Deploy Main LifeAdmin Core Service
echo "--> Deploying Core Service ($CORE_SVC)..."
gcloud run deploy "$CORE_SVC" \
  --source . \
  --region "$REGION" \
  --project "$PROJECT" \
  --allow-unauthenticated \
  --min-instances 1 \
  --max-instances 10 \
  --concurrency 20 \
  --timeout 300 \
  --no-cpu-throttling \
  --set-env-vars "GOOGLE_CLOUD_PROJECT=$PROJECT,GOOGLE_CLOUD_LOCATION=$REGION,GOOGLE_GENAI_USE_VERTEXAI=TRUE,MODEL=${MODEL:-gemini-3.5-flash},SMART_MODEL=${SMART_MODEL:-gemini-3.8-flash},COMPUTER_USE_MODEL=${COMPUTER_USE_MODEL:-gemini-3.8-flash},AGENT_ENGINE_ID=${AGENT_ENGINE_ID:-},BROWSER_WORKER_URL=$WORKER_URL" \
  --set-secrets "$SECRETS"

CORE_URL=$(gcloud run services describe "$CORE_SVC" --region "$REGION" --project "$PROJECT" --format='value(status.url)')

# 6. Configure Cloud Scheduler Periodic Tick (Holds and Standing Watches)
echo "--> Configuring Cloud Scheduler tick job..."
SA_COMPUTE="$(gcloud projects describe "$PROJECT" --format='value(projectNumber)')-compute@developer.gserviceaccount.com"
gcloud scheduler jobs create http "$CORE_SVC-tick" \
  --location "$REGION" \
  --project "$PROJECT" \
  --schedule "*/5 * * * *" \
  --http-method POST \
  --uri "$CORE_URL/scheduler/tick" \
  --headers "X-Api-Key=${INTERNAL_API_KEY:-change-me}" \
  --oidc-service-account-email "$SA_COMPUTE" \
  --oidc-token-audience "$CORE_URL" 2>/dev/null || \
gcloud scheduler jobs update http "$CORE_SVC-tick" \
  --location "$REGION" \
  --project "$PROJECT" \
  --uri "$CORE_URL/scheduler/tick" \
  --oidc-service-account-email "$SA_COMPUTE" \
  --oidc-token-audience "$CORE_URL"

echo "======================================================================"
echo "Deployment Complete!"
echo "Core Endpoint:           $CORE_URL"
echo "Browser Worker Endpoint: $WORKER_URL"
echo "Webhooks:                $CORE_URL/webhook/{whatsapp,imessage,email}"
echo "API Endpoint:            $CORE_URL/api/message"
echo "======================================================================"
