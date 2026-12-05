# Policy Gateway

Prototype local policy gateway for an OpenCode CLI agent using MiniMax through AWS Bedrock.

The intended architecture is:

1. OpenCode CLI proposes shell, file, network, or model calls.
2. The CLI sends those structured requests to this local gateway.
3. The gateway validates the request against `policy.yaml`, redacts secrets where needed, logs a JSONL audit event, and then forwards each allowed call to the local executor or Bedrock Runtime.
4. Tool outputs and model outputs can be sent back through `/v1/scan/output` for scanning, redaction, and audit logging.

Only allowed requests run, and the default policy stance is `deny`.

## Install

```bash
cd policy-gateway
python -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'
```

## Run

```bash
cd policy-gateway
./scripts/run_gateway.sh
```

The server listens on `http://127.0.0.1:8787`.

## Test

```bash
cd policy-gateway
python -m pytest
```

With the server running, smoke test the HTTP API:

```bash
cd policy-gateway
./scripts/smoke_test.sh
```

## Bedrock Dry Run

`DRY_RUN_BEDROCK=true` is the default. In dry-run mode, `/v1/model/bedrock` validates and redacts the request and returns the result locally, holding the AWS call until dry run is turned off:

```json
{
  "dry_run": true,
  "message": "bedrock invocation skipped"
}
```

To call Bedrock Runtime later, set:

```bash
export DRY_RUN_BEDROCK=false
export AWS_REGION=us-east-1
export BEDROCK_MODEL_ID=minimax-text-01
```

The Bedrock request body is intentionally generic in `src/policy_gateway/bedrock_client.py` so it can be adjusted to the exact MiniMax-on-Bedrock schema.

## Example Requests

Allowed `git status`:

```bash
curl -fsS -X POST http://127.0.0.1:8787/v1/tool/shell \
  -H 'Content-Type: application/json' \
  --data @examples/allowed_request.json
```

Denied `.env` read:

```bash
curl -fsS -X POST http://127.0.0.1:8787/v1/tool/read-file \
  -H 'Content-Type: application/json' \
  --data @examples/denied_secret_request.json
```

Prompt-injection scan:

```bash
curl -fsS -X POST http://127.0.0.1:8787/v1/scan/output \
  -H 'Content-Type: application/json' \
  --data @examples/prompt_injection_request.json
```

Dry-run Bedrock request:

```bash
curl -fsS -X POST http://127.0.0.1:8787/v1/model/bedrock \
  -H 'Content-Type: application/json' \
  --data @examples/bedrock_request.json
```

## OpenCode Integration Later

Configure OpenCode to use this gateway as the only path for side effects:

- shell calls -> `POST /v1/tool/shell`
- file reads -> `POST /v1/tool/read-file`
- file writes -> `POST /v1/tool/write-file`
- MiniMax model calls -> `POST /v1/model/bedrock`
- returned tool or model text -> `POST /v1/scan/output`

Send every request as structured JSON, shell commands included.

## Road to production

This is a prototype. Next on the list: authentication, mTLS, per-user policy overlays, streaming Bedrock responses, OS-level sandboxing, rate limits, distributed audit storage, approval workflow persistence, and a fully validated MiniMax provider payload schema.
