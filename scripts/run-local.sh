#!/usr/bin/env bash
# Starts the demo MCP servers, the gateway and the dashboard on this machine (no Docker).
# Needs Java 21, Maven, and Python 3.12 with servers/requirements.txt installed.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p data
PY=${PYTHON:-python3}
[ -x .venv/bin/python ] && PY=.venv/bin/python

[ -f gateway/target/gateway.jar ] || mvn -q -B -f gateway/pom.xml -DskipTests package
java -cp gateway/target/gateway.jar dev.mcpgateway.tools.DevTokens init config/dev-keys >/dev/null

export GATEWAY_DEV=${GATEWAY_DEV:-1}
export GATEWAY_ADMIN_TOKEN=${GATEWAY_ADMIN_TOKEN:-dev-admin-token-change-me}
# local only: lets the dashboard's policy playground save policies into policies/ (never set this on a shared host)
export GATEWAY_POLICY_EDITS=${GATEWAY_POLICY_EDITS:-1}

pids=()
for s in fetch:9101 filesystem:9102 github:9103; do
  "$PY" servers/demo_servers.py "${s%%:*}" --port "${s##*:}" > "data/${s%%:*}.log" 2>&1 & pids+=($!)
done
java -jar gateway/target/gateway.jar config/gateway.yaml > data/gateway.log 2>&1 & pids+=($!)
# token for the dashboard's "Run the demo" button (dev issuer, research-bot)
export DEMO_AGENT_TOKEN
DEMO_AGENT_TOKEN=$(java -cp gateway/target/gateway.jar dev.mcpgateway.tools.DevTokens mint config/dev-keys research-bot 1440)
"$PY" dashboard/server.py --port 8090 > data/dashboard.log 2>&1 & pids+=($!)
trap 'kill "${pids[@]}" 2>/dev/null' EXIT INT TERM

for i in $(seq 1 30); do curl -sf http://127.0.0.1:8080/healthz >/dev/null && break; sleep 1; done
echo "gateway    http://127.0.0.1:8080/mcp"
echo "dashboard  http://127.0.0.1:8090"
echo "token      scripts/dev-token.sh research-bot"
echo "Ctrl+C to stop. Logs in data/."
wait
