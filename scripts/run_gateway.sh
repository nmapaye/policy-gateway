#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
export DRY_RUN_BEDROCK="${DRY_RUN_BEDROCK:-true}"
export POLICY_GATEWAY_POLICY_PATH="${POLICY_GATEWAY_POLICY_PATH:-policy.yaml}"
PYTHON_BIN="${PYTHON_BIN:-python3}"

exec "$PYTHON_BIN" -m uvicorn policy_gateway.app:app --host 127.0.0.1 --port 8787
