#!/usr/bin/env bash
# Runs the policy tests: scripted scenarios against each policy, no servers needed.
#   scripts/policy-test.sh                      every policies/tests/*.test.yaml
#   scripts/policy-test.sh path/to/x.test.yaml  one file
set -euo pipefail
cd "$(dirname "$0")/.."
[ -f gateway/target/gateway.jar ] || mvn -q -B -f gateway/pom.xml -DskipTests package
exec java -cp gateway/target/gateway.jar dev.mcpgateway.tools.PolicyTest "${@:-policies/tests}"
