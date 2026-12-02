#!/usr/bin/env bash
# Deploys infra/main.bicep to a resource group. Needs the Azure CLI, logged in (az login).
#
# Free-tier public demo (default): images come from GitHub Container Registry (built by .github/workflows/images.yml
# and set to public), the dev issuer signs agent tokens, and nothing outside Container Apps' free grant is created.
#   AZ_SUBSCRIPTION="Azure for Students" AZ_RESOURCE_GROUP=mcpgw-demo AZ_LOCATION=eastus scripts/deploy-azure.sh
# The dev issuer's key pair lives in config/cloud-keys/ (created on first run, git-ignored). Keep it: it signs the
# demo button's token. Secrets are generated once into config/cloud-keys/secrets.env and reused.
#
# Production-like: USE_ACR=true builds images in Azure Container Registry; set GATEWAY_ISSUER, GATEWAY_AUDIENCE and
# GATEWAY_JWKS_URL for Entra ID or Keycloak; USE_KEY_VAULT=true PERSIST_AUDIT=true ENABLE_LOGS=true add the paid
# pieces. Optional: BUDGET_EMAIL, MONTHLY_BUDGET (default 1), IMAGE_TAG, DASHBOARD_PUBLIC (default true for the dev
# issuer), GATEWAY_PUBLIC (default false for the dev issuer), ENABLE_REDIS. WHAT_IF=1 shows the changes without
# making them (it still creates the empty resource group).
set -euo pipefail
cd "$(dirname "$0")/.."
: "${AZ_RESOURCE_GROUP:?}" "${AZ_LOCATION:?}"
# AZ_SUBSCRIPTION (name or ID) picks the subscription without changing the CLI's default.
SUB=()
[ -n "${AZ_SUBSCRIPTION:-}" ] && SUB=(--subscription "$AZ_SUBSCRIPTION")
TAG=${IMAGE_TAG:-$(git rev-parse --short=7 HEAD)}
KEYS=config/cloud-keys
JAR=gateway/target/gateway.jar

params=(imageTag="$TAG" useAcr="${USE_ACR:-false}" useKeyVault="${USE_KEY_VAULT:-false}"
  persistAudit="${PERSIST_AUDIT:-false}" enableLogs="${ENABLE_LOGS:-false}" enableRedis="${ENABLE_REDIS:-false}"
  budgetEmail="${BUDGET_EMAIL:-}" monthlyBudget="${MONTHLY_BUDGET:-1}" dashboardAllowedCidr="${DASHBOARD_ALLOWED_CIDR:-}")

mkdir -p "$KEYS"
if [ ! -f "$KEYS/secrets.env" ]; then
  umask 077
  printf 'GATEWAY_AUDIT_HMAC_KEY=%s\nGATEWAY_ADMIN_TOKEN=%s\n' "$(openssl rand -hex 32)" "$(openssl rand -hex 24)" > "$KEYS/secrets.env"
fi
# shellcheck disable=SC1091
source "$KEYS/secrets.env"
SECRET_KEYS=(auditHmacKey adminToken)
SECRET_VALS=("$GATEWAY_AUDIT_HMAC_KEY" "$GATEWAY_ADMIN_TOKEN")

if [ -n "${GATEWAY_JWKS_URL:-}" ]; then
  : "${GATEWAY_ISSUER:?}" "${GATEWAY_AUDIENCE:?}"
  params+=(issuer="$GATEWAY_ISSUER" audience="$GATEWAY_AUDIENCE" jwksUrl="$GATEWAY_JWKS_URL"
    dashboardPublic="${DASHBOARD_PUBLIC:-false}" gatewayPublic="${GATEWAY_PUBLIC:-true}")
else
  # dev issuer: the gateway trusts the public key; the private key stays on this machine
  [ -f "$JAR" ] || mvn -q -B -f gateway/pom.xml -DskipTests package
  java -cp "$JAR" dev.mcpgateway.tools.DevTokens init "$KEYS" >/dev/null
  DEMO_TOKEN=$(java -cp "$JAR" dev.mcpgateway.tools.DevTokens mint "$KEYS" research-bot 525600)
  SECRET_KEYS+=(jwks demoAgentToken)
  SECRET_VALS+=("$(cat "$KEYS/jwks.json")" "$DEMO_TOKEN")
  params+=(dashboardPublic="${DASHBOARD_PUBLIC:-true}" gatewayPublic="${GATEWAY_PUBLIC:-false}")
fi

# Secrets go in a parameters file (never on the command line, and JSON values stay strings).
SECRETS_FILE="$KEYS/secret-params.json"
umask 077
python3 - "$SECRETS_FILE" "${SECRET_KEYS[@]}" -- "${SECRET_VALS[@]}" <<'PY'
import json, sys
out, rest = sys.argv[1], sys.argv[2:]
i = rest.index("--")
keys, vals = rest[:i], rest[i + 1:]
json.dump({"$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#",
           "contentVersion": "1.0.0.0", "parameters": {k: {"value": v} for k, v in zip(keys, vals)}}, open(out, "w"))
PY
params+=("@$SECRETS_FILE")

az group create ${SUB[@]+"${SUB[@]}"} -n "$AZ_RESOURCE_GROUP" -l "$AZ_LOCATION" -o none

if [ "${USE_ACR:-false}" = true ]; then
  # First pass creates the registry (apps may fail to pull until images exist; the second pass fixes that).
  az deployment group create ${SUB[@]+"${SUB[@]}"} -g "$AZ_RESOURCE_GROUP" -f infra/main.bicep -p "${params[@]}" -o none 2>/dev/null || true
  REG=$(az acr list ${SUB[@]+"${SUB[@]}"} -g "$AZ_RESOURCE_GROUP" --query "[0].name" -o tsv)
  az acr build ${SUB[@]+"${SUB[@]}"} -r "$REG" -t "mcpgw-gateway:$TAG" -f deploy/gateway.Dockerfile . -o none
  az acr build ${SUB[@]+"${SUB[@]}"} -r "$REG" -t "mcpgw-servers:$TAG" servers -o none
  az acr build ${SUB[@]+"${SUB[@]}"} -r "$REG" -t "mcpgw-dashboard:$TAG" -f deploy/dashboard.Dockerfile . -o none
fi

if [ "${WHAT_IF:-}" = 1 ]; then
  # dry run: validate and list what would be created, change nothing
  az deployment group what-if ${SUB[@]+"${SUB[@]}"} -g "$AZ_RESOURCE_GROUP" -f infra/main.bicep -p "${params[@]}"
  exit
fi
az deployment group create ${SUB[@]+"${SUB[@]}"} -g "$AZ_RESOURCE_GROUP" -f infra/main.bicep -p "${params[@]}" --query properties.outputs -o jsonc
