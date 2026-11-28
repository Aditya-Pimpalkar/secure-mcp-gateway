#!/usr/bin/env bash
# Builds the three images in Azure Container Registry and deploys infra/main.bicep to a resource group.
# Needs the Azure CLI, logged in (az login), and these variables:
#   AZ_RESOURCE_GROUP, AZ_LOCATION, GATEWAY_ISSUER, GATEWAY_AUDIENCE, GATEWAY_JWKS_URL
# Optional: BUDGET_EMAIL, DASHBOARD_ALLOWED_CIDR, ENABLE_REDIS=true
# and the two secrets, generated once and kept (rotating the HMAC key makes old audit hashes incomparable):
#   GATEWAY_AUDIT_HMAC_KEY=$(openssl rand -hex 32)   GATEWAY_ADMIN_TOKEN=$(openssl rand -hex 24)
set -euo pipefail
cd "$(dirname "$0")/.."
: "${AZ_RESOURCE_GROUP:?}" "${AZ_LOCATION:?}" "${GATEWAY_ISSUER:?}" "${GATEWAY_AUDIENCE:?}" "${GATEWAY_JWKS_URL:?}"
TAG=${IMAGE_TAG:-$(git rev-parse --short HEAD)}
HMAC=${GATEWAY_AUDIT_HMAC_KEY:?generate once with: openssl rand -hex 32}
ADMIN=${GATEWAY_ADMIN_TOKEN:?generate once with: openssl rand -hex 24}

az group create -n "$AZ_RESOURCE_GROUP" -l "$AZ_LOCATION" -o none

common=(--resource-group "$AZ_RESOURCE_GROUP" --template-file infra/main.bicep
  --parameters issuer="$GATEWAY_ISSUER" audience="$GATEWAY_AUDIENCE" jwksUrl="$GATEWAY_JWKS_URL"
  auditHmacKey="$HMAC" adminToken="$ADMIN" imageTag="$TAG"
  enableRedis="${ENABLE_REDIS:-false}" dashboardAllowedCidr="${DASHBOARD_ALLOWED_CIDR:-}" budgetEmail="${BUDGET_EMAIL:-}")

# First pass creates the registry (apps may fail to pull until images exist; the second pass fixes that).
ACR=$(az deployment group create "${common[@]}" --query properties.outputs.registryLoginServer.value -o tsv 2>/dev/null || true)
if [ -z "$ACR" ]; then
  ACR=$(az acr list -g "$AZ_RESOURCE_GROUP" --query "[0].loginServer" -o tsv)
fi
REG=${ACR%%.*}
az acr build -r "$REG" -t "mcpgw-gateway:$TAG" -f deploy/gateway.Dockerfile . -o none
az acr build -r "$REG" -t "mcpgw-servers:$TAG" servers -o none
az acr build -r "$REG" -t "mcpgw-dashboard:$TAG" dashboard -o none

az deployment group create "${common[@]}" --query properties.outputs -o jsonc
