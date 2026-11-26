#!/usr/bin/env bash
# Prints a dev access token for an agent: scripts/dev-token.sh research-bot [ttl-minutes]
set -euo pipefail
cd "$(dirname "$0")/.."
java -cp gateway/target/gateway.jar dev.mcpgateway.tools.DevTokens mint config/dev-keys "${1:?agent id}" "${2:-1440}"
