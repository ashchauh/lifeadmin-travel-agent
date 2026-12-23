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

MODEL="${MODEL:-gemini-3.5-flash}"
SMART_MODEL="${SMART_MODEL:-gemini-3.8-flash}"
COMPUTER_USE_MODEL="${COMPUTER_USE_MODEL:-gemini-3.8-flash}"
AGENT_ENGINE_ID="${AGENT_ENGINE_ID:-}"
FX_RATES_TO_USD="${FX_RATES_TO_USD:-}"
OIDC_AUDIENCES="${OIDC_AUDIENCES:-}"
PUBLIC_BASE_URL="${PUBLIC_BASE_URL:-}"
SCHEDULER_SA_EMAIL="${SCHEDULER_SA_EMAIL:-}"
ALLOWED_MEDIA_HOSTS="${ALLOWED_MEDIA_HOSTS:-}"
CORE_SA="${CORE_SA:-}"
VPC_NETWORK="${VPC_NETWORK:-}"
VPC_SUBNET="${VPC_SUBNET:-}"
VPC_EGRESS="${VPC_EGRESS:-private-ranges-only}"

if { [ -n "$VPC_NETWORK" ] && [ -z "$VPC_SUBNET" ]; } || { [ -z "$VPC_NETWORK" ] && [ -n "$VPC_SUBNET" ]; }; then
  echo "Error: Set both VPC_NETWORK and VPC_SUBNET together, or leave both empty." >&2
  exit 1
fi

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

# 3. Resolve Service Accounts & Secret Manager Bindings (before any deploy)
PROJECT_NUMBER="$(gcloud projects describe "$PROJECT" --format='value(projectNumber)')"
SA_COMPUTE="${PROJECT_NUMBER}-compute@developer.gserviceaccount.com"
CORE_INVOKER_SA="${CORE_SA:-$SA_COMPUTE}"
SCHEDULER_SA="${SCHEDULER_SA_EMAIL:-$SA_COMPUTE}"

if ! gcloud secrets describe internal-key --project "$PROJECT" >/dev/null 2>&1; then
  echo "--> Creating secret 'internal-key' in Secret Manager..."
  openssl rand -hex 16 | tr -d '\n' | gcloud secrets create internal-key --data-file=- --project "$PROJECT"
fi

if ! gcloud secrets describe places-key --project "$PROJECT" >/dev/null 2>&1; then
  echo "--> Creating secret 'places-key' (placeholder) in Secret Manager..."
  echo -n "placeholder-places-key" | gcloud secrets create places-key --data-file=- --project "$PROJECT"
fi

if ! gcloud secrets describe worker-secret --project "$PROJECT" >/dev/null 2>&1; then
  echo "--> Creating secret 'worker-secret' in Secret Manager..."
  openssl rand -hex 32 | tr -d '\n' | gcloud secrets create worker-secret --data-file=- --project "$PROJECT"
fi

SECRETS="INTERNAL_API_KEY=internal-key:latest,GOOGLE_PLACES_API_KEY=places-key:latest,WORKER_SHARED_SECRET=worker-secret:latest"
WORKER_SECRETS="WORKER_SHARED_SECRET=worker-secret:latest"

# Optional secrets appended if present in Secret Manager (email/iMessage webhooks fail closed when absent)
for s in duffel-token:DUFFEL_TOKEN stripe-secret:STRIPE_SECRET_KEY twilio-token:TWILIO_AUTH_TOKEN google-oauth-secret:GOOGLE_OAUTH_CLIENT_SECRET email-webhook-token:EMAIL_WEBHOOK_TOKEN imessage-webhook-secret:IMESSAGE_WEBHOOK_SECRET; do
  SEC_NAME="${s%%:*}"
  ENV_NAME="${s##*:}"
  if gcloud secrets describe "$SEC_NAME" --project "$PROJECT" >/dev/null 2>&1; then
    SECRETS="$SECRETS,$ENV_NAME=$SEC_NAME:latest"
  fi
done

remove_worker_all_users() {
  local all_users
  all_users="$(gcloud run services get-iam-policy "$WORKER_SVC" \
    --region "$REGION" \
    --project "$PROJECT" \
    --flatten='bindings[].members' \
    --filter='bindings.role=roles/run.invoker AND bindings.members=allUsers' \
    --format='value(bindings.members)')"
  if printf '%s\n' "$all_users" | grep -qx 'allUsers'; then
    echo "--> Removing allUsers invoker binding from $WORKER_SVC..."
    gcloud run services remove-iam-policy-binding "$WORKER_SVC" \
      --region "$REGION" \
      --project "$PROJECT" \
      --member="allUsers" \
      --role="roles/run.invoker"
  fi
}

grant_worker_invoker() {
  echo "--> Granting roles/run.invoker on $WORKER_SVC to $CORE_INVOKER_SA..."
  gcloud run services add-iam-policy-binding "$WORKER_SVC" \
    --region "$REGION" \
    --project "$PROJECT" \
    --member="serviceAccount:${CORE_INVOKER_SA}" \
    --role="roles/run.invoker"
}

deploy_worker() {
  echo "--> Deploying Browser Worker Microservice ($WORKER_SVC)..."
  # Note: When VPC_NETWORK/VPC_SUBNET are set, --ingress internal requires core Direct VPC egress
  # with either --vpc-egress=private-ranges-only + Private Google Access + run.app -> private.googleapis.com DNS,
  # or --vpc-egress=all-traffic + Cloud NAT.
  local worker_args=(
    --source ./worker
    --region "$REGION"
    --project "$PROJECT"
    --no-allow-unauthenticated
    --cpu 2
    --memory 4Gi
    --concurrency 10
    --max-instances 5
    --timeout 300
    --set-env-vars "^|^PROFILE_DIR=/mnt/profiles"
    --set-secrets "$WORKER_SECRETS"
  )
  if [ -n "$VPC_NETWORK" ] && [ -n "$VPC_SUBNET" ]; then
    worker_args+=(--ingress internal)
  fi
  gcloud run deploy "$WORKER_SVC" "${worker_args[@]}"
  remove_worker_all_users
}

deploy_core() {
  local worker_url="$1"
  echo "--> Deploying Core Service ($CORE_SVC)..."
  local core_env="^|^GOOGLE_CLOUD_PROJECT=${PROJECT}|GOOGLE_CLOUD_LOCATION=${REGION}|GOOGLE_GENAI_USE_VERTEXAI=TRUE|MODEL=${MODEL}|SMART_MODEL=${SMART_MODEL}|COMPUTER_USE_MODEL=${COMPUTER_USE_MODEL}|AGENT_ENGINE_ID=${AGENT_ENGINE_ID}|BROWSER_WORKER_URL=${worker_url}|FX_RATES_TO_USD=${FX_RATES_TO_USD}|OIDC_AUDIENCES=${OIDC_AUDIENCES}|PUBLIC_BASE_URL=${PUBLIC_BASE_URL}|SCHEDULER_SA_EMAIL=${SCHEDULER_SA}|ALLOWED_MEDIA_HOSTS=${ALLOWED_MEDIA_HOSTS}"
  local core_args=(
    --source .
    --region "$REGION"
    --project "$PROJECT"
    --allow-unauthenticated
    --min-instances 1
    --max-instances 10
    --concurrency 20
    --timeout 300
    --no-cpu-throttling
    --set-env-vars "$core_env"
    --set-secrets "$SECRETS"
  )
  if [ -n "$CORE_SA" ]; then
    core_args+=(--service-account "$CORE_SA")
  fi
  if [ -n "$VPC_NETWORK" ] && [ -n "$VPC_SUBNET" ]; then
    core_args+=(--network "$VPC_NETWORK" --subnet "$VPC_SUBNET" --vpc-egress "$VPC_EGRESS")
  fi
  gcloud run deploy "$CORE_SVC" "${core_args[@]}"
}

# 4. Rollout Core & Browser Worker in skew-safe order
CORE_EXISTS=false
WORKER_EXISTS=false
if gcloud run services describe "$CORE_SVC" --region "$REGION" --project "$PROJECT" >/dev/null 2>&1; then
  CORE_EXISTS=true
fi
if gcloud run services describe "$WORKER_SVC" --region "$REGION" --project "$PROJECT" >/dev/null 2>&1; then
  WORKER_EXISTS=true
fi

if [ "$CORE_EXISTS" = true ] && [ -z "$PUBLIC_BASE_URL" ]; then
  PUBLIC_BASE_URL="$(gcloud run services describe "$CORE_SVC" --region "$REGION" --project "$PROJECT" --format='value(status.url)')"
fi

if [ "$CORE_EXISTS" = true ] && [ "$WORKER_EXISTS" = true ]; then
  WORKER_URL=$(gcloud run services describe "$WORKER_SVC" --region "$REGION" --project "$PROJECT" --format='value(status.url)')
  deploy_core "$WORKER_URL"
  grant_worker_invoker
  deploy_worker
else
  deploy_worker
  grant_worker_invoker
  WORKER_URL=$(gcloud run services describe "$WORKER_SVC" --region "$REGION" --project "$PROJECT" --format='value(status.url)')
  deploy_core "$WORKER_URL"
fi

echo "Browser Worker deployed at: $WORKER_URL"
CORE_URL=$(gcloud run services describe "$CORE_SVC" --region "$REGION" --project "$PROJECT" --format='value(status.url)')
if [ -z "$PUBLIC_BASE_URL" ]; then
  echo "--> Setting PUBLIC_BASE_URL on $CORE_SVC to $CORE_URL..."
  gcloud run services update "$CORE_SVC" \
    --region "$REGION" \
    --project "$PROJECT" \
    --update-env-vars "^|^PUBLIC_BASE_URL=${CORE_URL}"
  PUBLIC_BASE_URL="$CORE_URL"
fi

# 5. Configure Cloud Scheduler Periodic Tick (Holds and Standing Watches)
# Note: If a GCP org policy forces --no-allow-unauthenticated on lifeadmin-core, Cloud Run
# strips Cloud Scheduler's Authorization OIDC JWT to SIGNATURE_REMOVED_BY_GOOGLE; in that
# setup configure Cloud Scheduler to authenticate /scheduler/tick with X-Api-Key instead.
SCHEDULER_AUDIENCE="${PUBLIC_BASE_URL%/}"
echo "--> Configuring Cloud Scheduler tick job..."
if gcloud scheduler jobs describe "$CORE_SVC-tick" --location "$REGION" --project "$PROJECT" >/dev/null 2>&1; then
  gcloud scheduler jobs update http "$CORE_SVC-tick" \
    --location "$REGION" \
    --project "$PROJECT" \
    --uri "$CORE_URL/scheduler/tick" \
    --clear-headers \
    --oidc-service-account-email "$SCHEDULER_SA" \
    --oidc-token-audience "$SCHEDULER_AUDIENCE"
else
  gcloud scheduler jobs create http "$CORE_SVC-tick" \
    --location "$REGION" \
    --project "$PROJECT" \
    --schedule "*/5 * * * *" \
    --http-method POST \
    --uri "$CORE_URL/scheduler/tick" \
    --oidc-service-account-email "$SCHEDULER_SA" \
    --oidc-token-audience "$SCHEDULER_AUDIENCE"
fi

echo "======================================================================"
echo "Deployment Complete!"
echo "Core Endpoint:           $CORE_URL"
echo "Browser Worker Endpoint: $WORKER_URL"
echo "Webhooks:                $CORE_URL/webhook/{whatsapp,imessage,email}"
echo "API Endpoint:            $CORE_URL/api/message"
echo "======================================================================"
