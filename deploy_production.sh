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
ASYNC_DISPATCH_MODE="${ASYNC_DISPATCH_MODE:-cloud_tasks}"
CLOUD_TASKS_QUEUE="${CLOUD_TASKS_QUEUE:-lifeadmin-webhook-queue}"
TASKS_SA_EMAIL="${TASKS_SA_EMAIL:-}"
EMAIL_VERIFIED_DOMAINS="${EMAIL_VERIFIED_DOMAINS:-}"
ALLOWED_MEDIA_HOSTS="${ALLOWED_MEDIA_HOSTS:-}"
CORE_SA="${CORE_SA:-}"
CORE_ALLOW_UNAUTHENTICATED="${CORE_ALLOW_UNAUTHENTICATED:-true}"
# Default to 1 instance while InMemorySessionService is active until remote webnav moves sessions to VertexAiSessionService.
CORE_MAX_INSTANCES="${CORE_MAX_INSTANCES:-1}"
WORKER_CONCURRENCY="${WORKER_CONCURRENCY:-1}"
DEPLOY_FIRESTORE_INDEXES="${DEPLOY_FIRESTORE_INDEXES:-true}"
VPC_NETWORK="${VPC_NETWORK:-}"
VPC_SUBNET="${VPC_SUBNET:-}"
VPC_EGRESS="${VPC_EGRESS:-private-ranges-only}"

TWILIO_ACCOUNT_SID="${TWILIO_ACCOUNT_SID:-}"
TWILIO_WHATSAPP_FROM="${TWILIO_WHATSAPP_FROM:-}"
TWILIO_VOICE_FROM="${TWILIO_VOICE_FROM:-}"
VOICE_AGENT_URL="${VOICE_AGENT_URL:-}"
GOOGLE_OAUTH_CLIENT_ID="${GOOGLE_OAUTH_CLIENT_ID:-}"
ASSISTANT_EMAIL="${ASSISTANT_EMAIL:-}"
IMESSAGE_API_URL="${IMESSAGE_API_URL:-}"
PUSH_WEBHOOK_URL="${PUSH_WEBHOOK_URL:-}"

if [ -n "$AGENT_ENGINE_ID" ]; then
  echo "Error: AGENT_ENGINE_ID cannot be enabled until webnav moves to the remote browser worker." >&2
  exit 1
fi
if ! [[ "$CORE_MAX_INSTANCES" =~ ^[1-9][0-9]*$ ]]; then
  echo "Error: CORE_MAX_INSTANCES must be a positive integer." >&2
  exit 1
fi
if [ "$CORE_ALLOW_UNAUTHENTICATED" != "true" ] && [ "$CORE_ALLOW_UNAUTHENTICATED" != "false" ]; then
  echo "Error: CORE_ALLOW_UNAUTHENTICATED must be 'true' or 'false'." >&2
  exit 1
fi
if [ "$DEPLOY_FIRESTORE_INDEXES" != "true" ] && [ "$DEPLOY_FIRESTORE_INDEXES" != "false" ]; then
  echo "Error: DEPLOY_FIRESTORE_INDEXES must be 'true' or 'false'." >&2
  exit 1
fi
if [ "$ASYNC_DISPATCH_MODE" != "cloud_tasks" ] && [ "$ASYNC_DISPATCH_MODE" != "inline" ]; then
  echo "Error: ASYNC_DISPATCH_MODE must be 'cloud_tasks' or 'inline'." >&2
  exit 1
fi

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
  cloudtasks.googleapis.com \
  cloudbuild.googleapis.com \
  artifactregistry.googleapis.com \
  --project "$PROJECT"

deploy_firestore_indexes() {
  if [ "$DEPLOY_FIRESTORE_INDEXES" != "true" ] || [ ! -f firestore.indexes.json ]; then
    return 0
  fi
  echo "--> Deploying Firestore composite indexes from firestore.indexes.json..."
  local idx_lines idx_line cg field_args err
  idx_lines="$(python3 - << 'PY'
import json
from pathlib import Path
spec = json.loads(Path("firestore.indexes.json").read_text(encoding="utf-8"))
for entry in spec.get("indexes", []):
    cg = entry["collectionGroup"]
    fields = "|".join(f"{f['fieldPath']}={f['order'].lower()}" for f in entry.get("fields", []))
    print(f"{cg}\t{fields}")
PY
)"
  while IFS=$'\t' read -r cg fields; do
    [ -z "$cg" ] && continue
    field_args=()
    IFS='|' read -ra pairs <<< "$fields"
    for pair in "${pairs[@]}"; do
      fp="${pair%%=*}"
      ord="${pair##*=}"
      field_args+=(--field-config "field-path=${fp},order=${ord}")
    done
    if ! err=$(gcloud firestore indexes composite create --project "$PROJECT" --collection-group "$cg" "${field_args[@]}" --async 2>&1); then
      if printf '%s' "$err" | grep -qiE 'already exists|ALREADY_EXISTS'; then
        echo "    index already exists for $cg ($fields)"
      else
        echo "$err" >&2
        return 1
      fi
    fi
  done <<< "$idx_lines"
}

deploy_firestore_indexes

# Firestore TTL cleans up abandoned leases asynchronously. Acquisition checks
# expires_at in the transaction without waiting for Firestore to delete the lease.
enable_firestore_ttl() {
  echo "--> Ensuring Firestore TTL on browser_profile_leases.expires_at..."
  local ttl_list="" ttl_name="" ttl_state="" err=""
  if ttl_list="$(gcloud firestore fields ttls list \
    --collection-group=browser_profile_leases \
    --project "$PROJECT" \
    --format='value(name,ttlConfig.state)' 2>/dev/null)"; then
    while IFS=$'\t' read -r ttl_name ttl_state; do
      case "$ttl_name" in
        */fields/expires_at|expires_at)
          if [ "$ttl_state" = "ACTIVE" ] || [ "$ttl_state" = "CREATING" ]; then
            echo "    Firestore TTL on browser_profile_leases.expires_at already $ttl_state"
            return 0
          fi
          ;;
      esac
    done <<< "$ttl_list"
  fi
  if ! err=$(gcloud firestore fields ttls update expires_at \
    --collection-group=browser_profile_leases \
    --enable-ttl --async --project "$PROJECT" 2>&1); then
    if printf '%s' "$err" | grep -qiE 'FAILED_PRECONDITION|ALREADY_EXISTS|already enabled|being updated'; then
      echo "    Firestore TTL on browser_profile_leases.expires_at already enabled or updating"
      return 0
    fi
    echo "$err" >&2
    return 1
  fi
}

enable_firestore_ttl

# 2. Provision GCS Bucket for Persistent Browser Profiles (if not exists)
echo "--> Verifying GCS persistent profile bucket..."
if ! gcloud storage buckets describe "gs://$PROFILES_BUCKET" --project "$PROJECT" >/dev/null 2>&1; then
  gcloud storage buckets create "gs://$PROFILES_BUCKET" --project "$PROJECT" --location "$REGION"
fi

# 3. Resolve Service Accounts & Secret Manager Bindings (before any deploy)
PROJECT_NUMBER="$(gcloud projects describe "$PROJECT" --format='value(projectNumber)')"
SA_COMPUTE="${PROJECT_NUMBER}-compute@developer.gserviceaccount.com"
CORE_INVOKER_SA="${CORE_SA:-$SA_COMPUTE}"
SCHEDULER_SA="${SCHEDULER_SA_EMAIL:-$SA_COMPUTE}"
TASKS_SA="${TASKS_SA_EMAIL:-$CORE_INVOKER_SA}"

if ! gcloud secrets describe internal-key --project "$PROJECT" >/dev/null 2>&1; then
  echo "--> Creating secret 'internal-key' in Secret Manager..."
  openssl rand -hex 16 | tr -d '\n' | gcloud secrets create internal-key --data-file=- --project "$PROJECT"
fi

if ! gcloud secrets describe worker-secret --project "$PROJECT" >/dev/null 2>&1; then
  echo "--> Creating secret 'worker-secret' in Secret Manager..."
  openssl rand -hex 32 | tr -d '\n' | gcloud secrets create worker-secret --data-file=- --project "$PROJECT"
fi

SECRETS="INTERNAL_API_KEY=internal-key:latest,WORKER_SHARED_SECRET=worker-secret:latest"
WORKER_SECRETS="WORKER_SHARED_SECRET=worker-secret:latest"

# Optional secrets appended if present in Secret Manager (email/iMessage webhooks fail closed when absent)
for s in places-key:GOOGLE_PLACES_API_KEY duffel-token:DUFFEL_TOKEN stripe-secret:STRIPE_SECRET_KEY twilio-token:TWILIO_AUTH_TOKEN google-oauth-secret:GOOGLE_OAUTH_CLIENT_SECRET email-webhook-token:EMAIL_WEBHOOK_TOKEN imessage-webhook-secret:IMESSAGE_WEBHOOK_SECRET sendgrid-api-key:SENDGRID_API_KEY imessage-api-key:IMESSAGE_API_KEY; do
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

grant_worker_bucket_access() {
  echo "--> Granting roles/storage.objectAdmin on gs://$PROFILES_BUCKET to $SA_COMPUTE..."
  echo "    Ensure the worker service account can read, write, and delete browser_profile_leases documents in Firestore."
  gcloud storage buckets add-iam-policy-binding "gs://$PROFILES_BUCKET" \
    --project "$PROJECT" \
    --member="serviceAccount:${SA_COMPUTE}" \
    --role="roles/storage.objectAdmin" >/dev/null
}

configure_cloud_tasks() {
  if [ "$ASYNC_DISPATCH_MODE" != "cloud_tasks" ]; then
    return 0
  fi
  echo "--> Configuring Cloud Tasks queue ($CLOUD_TASKS_QUEUE)..."
  if gcloud tasks queues describe "$CLOUD_TASKS_QUEUE" --location "$REGION" --project "$PROJECT" >/dev/null 2>&1; then
    gcloud tasks queues update "$CLOUD_TASKS_QUEUE" \
      --location "$REGION" \
      --project "$PROJECT" \
      --max-attempts=5 \
      --max-dispatches-per-second=20
  else
    gcloud tasks queues create "$CLOUD_TASKS_QUEUE" \
      --location "$REGION" \
      --project "$PROJECT" \
      --max-attempts=5 \
      --max-dispatches-per-second=20
  fi
  gcloud tasks queues add-iam-policy-binding "$CLOUD_TASKS_QUEUE" \
    --location "$REGION" \
    --project "$PROJECT" \
    --member="serviceAccount:${CORE_INVOKER_SA}" \
    --role="roles/cloudtasks.enqueuer" >/dev/null
  gcloud iam service-accounts add-iam-policy-binding "$TASKS_SA" \
    --project "$PROJECT" \
    --member="serviceAccount:${CORE_INVOKER_SA}" \
    --role="roles/iam.serviceAccountUser" >/dev/null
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
    --execution-environment gen2
    --add-volume "name=profiles,type=cloud-storage,bucket=${PROFILES_BUCKET},mount-options=uid=10001;gid=10001"
    --add-volume-mount "volume=profiles,mount-path=/mnt/profiles"
    --cpu 2
    --memory 4Gi
    --concurrency "$WORKER_CONCURRENCY"
    --max-instances 5
    --timeout 300
    --update-env-vars "^|^PROFILE_DIR=/mnt/profiles|PROFILE_STAGE_DIR=/tmp/profile-work|GOOGLE_CLOUD_PROJECT=${PROJECT}|PROFILE_LOCK_MODE=firestore"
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
  local tasks_key_flag="false"
  if [ "$CORE_ALLOW_UNAUTHENTICATED" = "false" ]; then
    tasks_key_flag="true"
  fi
  local core_env="^|^GOOGLE_CLOUD_PROJECT=${PROJECT}|GOOGLE_CLOUD_LOCATION=${REGION}|GOOGLE_GENAI_USE_VERTEXAI=TRUE|MODEL=${MODEL}|SMART_MODEL=${SMART_MODEL}|COMPUTER_USE_MODEL=${COMPUTER_USE_MODEL}|BROWSER_WORKER_URL=${worker_url}|SCHEDULER_SA_EMAIL=${SCHEDULER_SA}|ASYNC_DISPATCH_MODE=${ASYNC_DISPATCH_MODE}|CLOUD_TASKS_QUEUE=${CLOUD_TASKS_QUEUE}|TASKS_SA_EMAIL=${TASKS_SA}|TASKS_ALLOW_INTERNAL_API_KEY=${tasks_key_flag}|TASKS_INCLUDE_API_KEY=${tasks_key_flag}"
  local opt_var opt_val
  for opt_var in AGENT_ENGINE_ID FX_RATES_TO_USD OIDC_AUDIENCES PUBLIC_BASE_URL EMAIL_VERIFIED_DOMAINS ALLOWED_MEDIA_HOSTS TWILIO_ACCOUNT_SID TWILIO_WHATSAPP_FROM TWILIO_VOICE_FROM VOICE_AGENT_URL GOOGLE_OAUTH_CLIENT_ID ASSISTANT_EMAIL IMESSAGE_API_URL PUSH_WEBHOOK_URL; do
    opt_val="${!opt_var:-}"
    if [ -n "$opt_val" ]; then
      core_env="${core_env}|${opt_var}=${opt_val}"
    fi
  done
  local core_args=(
    --source .
    --region "$REGION"
    --project "$PROJECT"
    --min-instances 1
    --max-instances "$CORE_MAX_INSTANCES"
    --concurrency 20
    --timeout 300
    --no-cpu-throttling
    --update-env-vars "$core_env"
    --set-secrets "$SECRETS"
  )
  if [ "$CORE_ALLOW_UNAUTHENTICATED" = "true" ]; then
    core_args+=(--allow-unauthenticated)
  else
    core_args+=(--no-allow-unauthenticated)
  fi
  if [ -n "$CORE_SA" ]; then
    echo "--> Using custom service account $CORE_SA (ensure it holds roles/datastore.user, roles/aiplatform.user, roles/secretmanager.secretAccessor)."
    core_args+=(--service-account "$CORE_SA")
  fi
  if [ -n "$VPC_NETWORK" ] && [ -n "$VPC_SUBNET" ]; then
    core_args+=(--network "$VPC_NETWORK" --subnet "$VPC_SUBNET" --vpc-egress "$VPC_EGRESS")
  fi
  gcloud run deploy "$CORE_SVC" "${core_args[@]}"
}

# 4. Rollout Core & Browser Worker in skew-safe order
grant_worker_bucket_access
configure_cloud_tasks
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
if [ "$CORE_ALLOW_UNAUTHENTICATED" = "false" ]; then
  SCHEDULER_AUDIENCE="${CORE_URL%/}"
else
  SCHEDULER_AUDIENCE="${PUBLIC_BASE_URL%/}"
fi
echo "--> Configuring Cloud Scheduler tick job..."
if [ "$CORE_ALLOW_UNAUTHENTICATED" = "true" ]; then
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
else
  echo "--> Granting roles/run.invoker on $CORE_SVC to $SCHEDULER_SA and reading internal-key for Cloud Scheduler..."
  gcloud run services add-iam-policy-binding "$CORE_SVC" \
    --region "$REGION" \
    --project "$PROJECT" \
    --member="serviceAccount:${SCHEDULER_SA}" \
    --role="roles/run.invoker" >/dev/null
  if [ "$ASYNC_DISPATCH_MODE" = "cloud_tasks" ] && [ "$TASKS_SA" != "$SCHEDULER_SA" ]; then
    echo "--> Granting roles/run.invoker on $CORE_SVC to $TASKS_SA..."
    gcloud run services add-iam-policy-binding "$CORE_SVC" \
      --region "$REGION" \
      --project "$PROJECT" \
      --member="serviceAccount:${TASKS_SA}" \
      --role="roles/run.invoker" >/dev/null
  fi
  SCHEDULER_API_KEY="$(gcloud secrets versions access latest --secret=internal-key --project "$PROJECT")"
  if gcloud scheduler jobs describe "$CORE_SVC-tick" --location "$REGION" --project "$PROJECT" >/dev/null 2>&1; then
    gcloud scheduler jobs update http "$CORE_SVC-tick" \
      --location "$REGION" \
      --project "$PROJECT" \
      --uri "$CORE_URL/scheduler/tick" \
      --update-headers "X-Api-Key=${SCHEDULER_API_KEY}" \
      --oidc-service-account-email "$SCHEDULER_SA" \
      --oidc-token-audience "$SCHEDULER_AUDIENCE"
  else
    gcloud scheduler jobs create http "$CORE_SVC-tick" \
      --location "$REGION" \
      --project "$PROJECT" \
      --schedule "*/5 * * * *" \
      --http-method POST \
      --uri "$CORE_URL/scheduler/tick" \
      --headers "X-Api-Key=${SCHEDULER_API_KEY}" \
      --oidc-service-account-email "$SCHEDULER_SA" \
      --oidc-token-audience "$SCHEDULER_AUDIENCE"
  fi
fi

echo "======================================================================"
echo "Deployment Complete!"
echo "Core Endpoint:           $CORE_URL"
echo "Browser Worker Endpoint: $WORKER_URL"
echo "Webhooks:                $CORE_URL/webhook/{whatsapp,imessage,email}"
echo "API Endpoint:            $CORE_URL/api/message"
echo "======================================================================"
