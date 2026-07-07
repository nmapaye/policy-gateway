from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import FastAPI

from .audit import AuditLogger
from .bedrock_client import BedrockClient
from .evaluator import PolicyEvaluator
from .policy import load_policy
from .redaction import redact_text
from .schemas import (
    BedrockModelRequest,
    GatewayDecision,
    GatewayResponse,
    OutputScanRequest,
    ReadFileRequest,
    ShellCommandRequest,
    WriteFileRequest,
)
from .settings import get_settings
from .tool_executor import execute_command

BASE_DIR = Path.cwd().resolve()
SETTINGS = get_settings()
POLICY = load_policy(SETTINGS.policy_path)
EVALUATOR = PolicyEvaluator(POLICY, base_dir=BASE_DIR)
AUDIT = AuditLogger(POLICY.get("audit", {}).get("log_path", "audit.log"), base_dir=BASE_DIR)
BEDROCK = BedrockClient(SETTINGS)

app = FastAPI(title="Policy Gateway", version="0.1.0")


@app.get("/healthz")
def healthz() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/v1/tool/shell", response_model=GatewayResponse)
def tool_shell(request: ShellCommandRequest) -> GatewayResponse:
    evaluation = EVALUATOR.evaluate_command(request.command, request.cwd, request.requires_network)
    if evaluation.decision != GatewayDecision.ALLOW:
        response = GatewayResponse(decision=evaluation.decision, reason=evaluation.reason)
        _audit(request.session_id, "/v1/tool/shell", "shell", response, request.model_dump())
        return response

    cwd_result = EVALUATOR.evaluate_read_path(request.cwd, treat_as_directory=True)
    if cwd_result.resolved_path is None:
        response = GatewayResponse(decision=GatewayDecision.ERROR, reason="cwd resolution failed")
        _audit(request.session_id, "/v1/tool/shell", "shell", response, request.model_dump())
        return response

    result = execute_command(request.command, cwd_result.resolved_path, request.timeout_seconds)
    response = GatewayResponse(
        decision=GatewayDecision.ALLOW,
        reason=evaluation.reason,
        stdout=result.stdout,
        stderr=result.stderr,
        exit_code=result.exit_code,
    )
    _audit(request.session_id, "/v1/tool/shell", "shell", response, request.model_dump(), response.model_dump())
    return response


@app.post("/v1/tool/read-file", response_model=GatewayResponse)
def read_file(request: ReadFileRequest) -> GatewayResponse:
    evaluation = EVALUATOR.evaluate_read_path(request.path)
    if evaluation.decision != GatewayDecision.ALLOW or evaluation.resolved_path is None:
        response = GatewayResponse(decision=evaluation.decision, reason=evaluation.reason)
        _audit(request.session_id, "/v1/tool/read-file", "read-file", response, request.model_dump())
        return response
    try:
        content = evaluation.resolved_path.read_text(encoding="utf-8")
    except OSError as exc:
        response = GatewayResponse(decision=GatewayDecision.ERROR, reason=str(exc), path=str(evaluation.resolved_path))
        _audit(request.session_id, "/v1/tool/read-file", "read-file", response, request.model_dump())
        return response
    response = GatewayResponse(decision=GatewayDecision.ALLOW, reason=evaluation.reason, content=content, path=str(evaluation.resolved_path))
    _audit(request.session_id, "/v1/tool/read-file", "read-file", response, request.model_dump(), {"content_hash_only": True})
    return response


@app.post("/v1/tool/write-file", response_model=GatewayResponse)
def write_file(request: WriteFileRequest) -> GatewayResponse:
    evaluation = EVALUATOR.evaluate_write_path(request.path)
    if evaluation.decision != GatewayDecision.ALLOW or evaluation.resolved_path is None:
        response = GatewayResponse(decision=evaluation.decision, reason=evaluation.reason, path=str(evaluation.resolved_path) if evaluation.resolved_path else None)
        _audit(request.session_id, "/v1/tool/write-file", "write-file", response, _safe_write_payload(request))
        return response
    try:
        evaluation.resolved_path.parent.mkdir(parents=True, exist_ok=True)
        evaluation.resolved_path.write_text(request.content, encoding="utf-8")
    except OSError as exc:
        response = GatewayResponse(decision=GatewayDecision.ERROR, reason=str(exc), path=str(evaluation.resolved_path))
        _audit(request.session_id, "/v1/tool/write-file", "write-file", response, _safe_write_payload(request))
        return response
    response = GatewayResponse(decision=GatewayDecision.ALLOW, reason=evaluation.reason, path=str(evaluation.resolved_path))
    _audit(request.session_id, "/v1/tool/write-file", "write-file", response, _safe_write_payload(request), response.model_dump())
    return response


@app.post("/v1/model/bedrock", response_model=GatewayResponse)
def model_bedrock(request: BedrockModelRequest) -> GatewayResponse:
    prompt_text = _model_text(request)
    redacted_text, redaction_count, flags = redact_text(prompt_text)
    evaluation = EVALUATOR.evaluate_model(request.model_id, len(redacted_text))
    if evaluation.decision != GatewayDecision.ALLOW:
        response = GatewayResponse(decision=evaluation.decision, reason=evaluation.reason, redaction_count=redaction_count, flags=flags)
        _audit(request.session_id, "/v1/model/bedrock", "bedrock", response, _safe_model_payload(request, redacted_text), redaction_count=redaction_count)
        return response

    payload = request.model_dump()
    if request.prompt is not None:
        payload["prompt"] = redact_text(request.prompt)[0]
    if request.messages is not None:
        payload["messages"] = _redact_messages(request.messages)

    model_response = BEDROCK.invoke_minimax(payload)
    response = GatewayResponse(
        decision=GatewayDecision.ALLOW,
        reason=evaluation.reason,
        redaction_count=redaction_count,
        flags=flags,
        model_response=model_response,
    )
    _audit(request.session_id, "/v1/model/bedrock", "bedrock", response, _safe_model_payload(request, redacted_text), model_response, redaction_count)
    return response


@app.post("/v1/scan/output", response_model=GatewayResponse)
def scan_output(request: OutputScanRequest) -> GatewayResponse:
    redacted, redaction_count, flags = redact_text(request.output)
    reason = "risk flags detected" if flags else "no risk flags detected"
    response = GatewayResponse(
        decision=GatewayDecision.ALLOW,
        reason=reason,
        redacted_output=redacted,
        redaction_count=redaction_count,
        flags=flags,
    )
    _audit(request.session_id, "/v1/scan/output", request.source, response, {"source": request.source, "output_hash_only": True}, response.model_dump(), redaction_count)
    return response


def _audit(
    session_id: str,
    endpoint: str,
    action: str,
    response: GatewayResponse,
    input_payload: Any,
    output_payload: Any | None = None,
    redaction_count: int | None = None,
) -> None:
    AUDIT.log(
        session_id=session_id,
        endpoint=endpoint,
        action=action,
        decision=response.decision.value,
        reason=response.reason,
        policy_version=EVALUATOR.policy_version,
        input_payload=input_payload,
        output_payload=output_payload,
        redaction_count=redaction_count,
    )


def _safe_write_payload(request: WriteFileRequest) -> dict[str, Any]:
    return {"session_id": request.session_id, "path": request.path, "content_hash_only": True}


def _safe_model_payload(request: BedrockModelRequest, redacted_text: str) -> dict[str, Any]:
    return {
        "session_id": request.session_id,
        "model_id": request.model_id,
        "redacted_text_hash_only": True,
        "redacted_text_length": len(redacted_text),
    }


def _model_text(request: BedrockModelRequest) -> str:
    parts: list[str] = []
    if request.prompt:
        parts.append(request.prompt)
    for message in request.messages or []:
        content = message.get("content")
        if isinstance(content, str):
            parts.append(content)
        elif isinstance(content, list):
            parts.extend(str(item) for item in content)
    return "\n".join(parts)


def _redact_messages(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    redacted_messages: list[dict[str, Any]] = []
    for message in messages:
        copy = dict(message)
        if isinstance(copy.get("content"), str):
            copy["content"] = redact_text(copy["content"])[0]
        redacted_messages.append(copy)
    return redacted_messages
